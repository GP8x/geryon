// The ChangeSet IR: both encodings, the op table's checks, and applying one to a
// program, all or nothing.

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <functional>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string_view>
#include <thread>
#include <chrono>
#include <cstdio>
#include <variant>

#include "geryon/analysis/table_search.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/search/search.hh"
#include "geryon/edit/c_header.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/describe.hh"
#include "geryon/changeset/offset_table.hh"
#include "geryon/changeset/organize.hh"
#include "geryon/changeset/replace.hh"
#include "geryon/changeset/strings.hh"
#include "geryon/copy/formats.hh"
#include "geryon/copy/markup.hh"
#include "geryon/search/strings.hh"
#include "geryon/changeset/enum_session.hh"
#include "geryon/changeset/type_session.hh"
#include "geryon/changeset/type_c.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/db/writer.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/edit/type_view.hh"
#include "geryon/edit/value_preview.hh"
#include "geryon/edit/auto_structure.hh"
#include "geryon/edit/evidence.hh"
#include "geryon/edit/duplicates.hh"
#include "geryon/analysis/classes.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/patches.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/type_layout.hh"
#include "geryon/program/symbols.hh"
#include "geryon/program/dump.hh"
#include "geryon/project/project.hh"
#include "ghidra_fixture.hh"
#include "test_support.hh"

using namespace geryon;
using namespace geryon::changeset;

namespace {

Item item(std::string op, Value::Object fields) {
  Item out;
  out.op = std::move(op);
  out.fields = std::move(fields);
  return out;
}

Value text(std::string s) { return Value::text(std::move(s)); }

ChangeSet sample() {
  ChangeSet cs;
  cs.label = "Name things";
  cs.origin = "changeset_test";
  cs.items.push_back(item("create_label", {{"address", text("ram:00401000")}, {"name", text("start")}}));
  Item renamed = item("rename", {{"address", text("ram:00401000")}, {"name", text("FUN_00401000")}, {"new_name", text("parse_header")}});
  renamed.n = 7;
  renamed.source = Source::Analysis;
  renamed.expect = {{"symbol", text("FUN_00401000")}, {"function", Value::boolean(true)}};
  renamed.rationale = "it reads the header";
  renamed.confidence = 0.75;
  cs.items.push_back(std::move(renamed));
  cs.items.push_back(item("write_bytes", {{"address", text("ram:00401010")}, {"hex", Value::bytes({0x90, 0x00, 0xff})}}));
  cs.items.push_back(item("comment", {{"address", text("ram:00401010")}, {"kind", text("EOL")}, {"text", Value{}}}));
  cs.items.push_back(item("equate_set", {{"address", text("ram:00401010")}, {"op_index", Value::integer(1)}, {"value", Value::integer(-5)}, {"name", text("MINUS_FIVE")},
                                         {"hash", Value::unsigned_integer(0xfedcba9876543210ULL)}}));
  cs.items.push_back(item("function_update", {{"entry", text("ram:00401000")},
                                              {"params", Value::list({Value::object({{"name", text("a")}, {"type", text("int")}}), Value::object({{"stack", Value::integer(8)}})})},
                                              {"return", text("void")}}));
  return cs;
}

/// A new file archive with `lines` (a ChangeSet, an item a line) applied an item at a time, going
/// on past failures, as the type edit check applies them.
struct ArchiveRun {
  std::unique_ptr<edit::Editor> editor;
  std::map<std::size_t, std::string> failed;  ///< by item
};

ArchiveRun archive_with(const std::string& lines) {
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  auto changes = from_json(lines);
  REQUIRE_MESSAGE(changes, (changes ? "" : changes.error().message));
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.keep_going = true;
  auto applied = apply_to_archive(**editor, *changes, options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().message));
  ArchiveRun out{std::move(*editor), {}};
  for (const Failure& f : applied->failures) out.failed[f.index] = f.error.message;
  return out;
}

/// More of a ChangeSet applied to a run's archive: whether every item applied.
bool apply_more(ArchiveRun& run, const std::string& lines) {
  auto changes = from_json(lines);
  REQUIRE_MESSAGE(changes, (changes ? "" : changes.error().message));
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  auto applied = apply_to_archive(*run.editor, *changes, options);
  return applied && applied->failures.empty();
}

const program::TypeComponent& member(const program::DataTypeRecord& t, std::string_view name) {
  const auto it = std::ranges::find_if(t.components, [&](const program::TypeComponent& c) { return c.name == std::optional<std::string>(name); });
  REQUIRE(it != t.components.end());
  return *it;
}

}  // namespace

TEST_CASE("a ChangeSet comes back the same from JSON and from binary") {
  const ChangeSet cs = sample();
  REQUIRE(validate(cs));
  auto from_document = from_json(to_json(cs, true));
  REQUIRE(from_document);
  CHECK(*from_document == cs);
  auto from_lines = from_json(to_json_lines(cs));
  REQUIRE(from_lines);
  CHECK(from_lines->items == cs.items);
  const std::vector<std::uint8_t> bytes = encode(cs);
  CHECK(is_encoded(bytes));
  auto decoded = decode(bytes);
  REQUIRE(decoded);
  CHECK(*decoded == cs);
  // Bytes are hex in JSON, and a big unsigned stays unsigned.
  const std::string lines = to_json_lines(cs);
  CHECK(lines.find("\"hex\":\"9000ff\"") != std::string::npos);
  CHECK(lines.find("18364758544493064720") != std::string::npos);
}

TEST_CASE("the op table says what fits") {
  CHECK(validate(item("disassemble", {{"address", text("ram:1000")}})));
  CHECK(validate(item("disassemble", {{"address", text("1000")}})));
  const auto refused = [](const Item& i, std::string_view why) {
    auto r = validate(i);
    REQUIRE_FALSE(r);
    CHECK_MESSAGE(r.error().message.find(why) != std::string::npos, r.error().message);
  };
  refused(item("no_such_op", {}), "no op called");
  refused(item("disassemble", {}), "needs `address`");
  refused(item("disassemble", {{"address", text("ram:xyz")}}), "has to be an address");
  refused(item("disassemble", {{"address", Value::integer(4096)}}), "has to be an address");
  refused(item("disassemble", {{"address", text("ram:1000")}, {"extra", Value::boolean(true)}}), "doesn't take `extra`");
  refused(item("comment", {{"address", text("ram:1000")}, {"kind", text("SIDE")}, {"text", text("x")}}), "one of EOL");
  refused(item("clear_options", {{"address", text("1")}, {"end", text("2")}, {"options", Value::object({{"everything", Value::boolean(true)}})}}), "doesn't take `everything`");
  refused(item("undo", {}), "can't be part of a ChangeSet");
  CHECK(validate(item("undo", {}), nullptr, true));
  Item expecting = item("disassemble", {{"address", text("1")}});
  expecting.expect = {{"color", text("red")}};
  refused(expecting, "nothing to expect called");
  expecting.expect = {{"comment", text("x")}};
  refused(expecting, "with a comment `kind`");
  Item sure = item("disassemble", {{"address", text("1")}});
  sure.confidence = 1.5;
  refused(sure, "from 0 to 1");
  // A whole set names its item.
  ChangeSet cs;
  cs.items.push_back(item("disassemble", {{"address", text("1")}}));
  cs.items.push_back(item("disassemble", {}));
  cs.items.back().n = 41;
  auto r = validate(cs);
  REQUIRE_FALSE(r);
  CHECK(r.error().message.starts_with("item 41 (disassemble)"));
}

TEST_CASE("JSON that isn't a ChangeSet says why") {
  CHECK_FALSE(from_json("{\"items\": 3}"));
  CHECK_FALSE(from_json("{\"changeset\": 2, \"items\": []}"));
  CHECK_FALSE(from_json("[1, 2]"));
  auto bad_line = from_json("{\"op\": \"disassemble\", \"address\": \"1\"}\n{\"op\": 5}\n");
  REQUIRE_FALSE(bad_line);
  CHECK(bad_line.error().message.starts_with("line 2"));
  auto bad_hex = item_from_json("{\"op\": \"write_bytes\", \"address\": \"1\", \"hex\": \"9g\"}");
  REQUIRE_FALSE(bad_hex);
  CHECK(bad_hex.error().message.find("isn't hex") != std::string::npos);
  auto empty = from_json("  \n");
  REQUIRE(empty);
  CHECK(empty->items.empty());
  // A label or origin that isn't text is refused, not thrown about (found by changeset_fuzz).
  auto numbered = from_json("{\"label\": 1, \"items\": []}");
  REQUIRE_FALSE(numbered);
  CHECK(numbered.error().message == "`label` has to be text");
  CHECK_FALSE(from_json("{\"origin\": [], \"items\": []}"));
  auto unlabeled = from_json("{\"label\": null, \"items\": []}");
  REQUIRE(unlabeled);
  CHECK(unlabeled->label.empty());
}

TEST_CASE("a broken binary ChangeSet is an error, never a crash") {
  const std::vector<std::uint8_t> good = encode(sample());
  // Every truncation, and every byte flipped, at least decodes or fails cleanly.
  for (std::size_t n = 0; n < good.size(); ++n) {
    CHECK_FALSE(decode(std::span(good).first(n)));
  }
  for (std::size_t i = 0; i < good.size(); ++i) {
    std::vector<std::uint8_t> bad = good;
    bad[i] ^= 0xff;
    (void)decode(bad);
  }
  std::vector<std::uint8_t> extra = good;
  extra.push_back(0);
  CHECK_FALSE(decode(extra));
  // Lists inside lists, past what's allowed.
  std::vector<std::uint8_t> deep = {'G', 'Y', 'C', 'S', 1, 1, 1, 'x', 0, 0, 1, 0, 0, 0, 1, 0};
  for (int i = 0; i < 200; ++i) {
    deep.push_back(static_cast<std::uint8_t>(Value::Kind::List));
    deep.push_back(1);
  }
  deep.push_back(0);
  auto too_deep = decode(deep);
  REQUIRE_FALSE(too_deep);
  // What the changeset fuzzer found: a number that isn't one, which JSON can't say either and
  // which would never come back equal to itself.
  for (const double odd : {std::numeric_limits<double>::quiet_NaN(), std::numeric_limits<double>::infinity()}) {
    ChangeSet with;
    with.items.push_back(item("disassemble", {{"address", Value::text("1")}}));
    with.items.back().confidence = odd;
    auto read = decode(encode(with));
    REQUIRE_FALSE(read);
    CHECK(read.error().message.find("a number in a ChangeSet is finite") != std::string::npos);
  }
}

TEST_CASE("what the changeset fuzzer found reads, or is refused, and comes back the same") {
  // tests/fuzz/regressions/changeset_fuzz: each input as the fuzzer takes it, its first byte saying
  // JSON (odd) or the binary encoding.
  int inputs = 0;
  for (const auto& file : std::filesystem::directory_iterator(std::filesystem::path(GERYON_FUZZ_REGRESSIONS) / "changeset_fuzz")) {
    INFO(file.path().string());
    ++inputs;
    std::ifstream in(file.path(), std::ios::binary);
    const std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    REQUIRE_FALSE(data.empty());
    const std::span<const std::uint8_t> rest(data.data() + 1, data.size() - 1);
    auto read = (data[0] & 1) != 0 ? from_json(std::string_view(reinterpret_cast<const char*>(rest.data()), rest.size())) : decode(rest);
    if (!read) continue;
    (void)validate(*read, nullptr, true);
    (void)describe(*read);
    auto again = decode(encode(*read));
    REQUIRE(again.has_value());
    CHECK(*again == *read);
  }
  CHECK(inputs >= 2);
}

TEST_CASE("a diff matches items by what they're about") {
  const ChangeSet before = sample();
  ChangeSet after = before;
  after.items.erase(after.items.begin());
  after.items[0].fields[2].second = text("read_header");
  after.items.push_back(item("disassemble", {{"address", text("ram:2000")}}));
  const std::vector<Difference> d = diff(before, after);
  REQUIRE(d.size() == 3);
  CHECK(d[0].kind == Difference::Kind::Changed);
  CHECK(d[1].kind == Difference::Kind::Added);
  CHECK(d[2].kind == Difference::Kind::Removed);
  const std::string text = describe_diff(before, after);
  CHECK(text.find("+ disassemble ram:2000") != std::string::npos);
  CHECK(text.find("\"parse_header\"") != std::string::npos);
  CHECK(describe_diff(before, before).empty());
  CHECK(describe(sample()).find("rename ram:00401000 \"FUN_00401000\" -> \"parse_header\" [analysis] (75%)") != std::string::npos);
  // What the changeset fuzzer found: a set that wasn't validated, its confidence far out of range.
  ChangeSet wild;
  wild.items.push_back(item("disassemble", {{"address", Value::text("1")}}));
  wild.items.back().confidence = 1.88101e187;
  CHECK(describe(wild).find("disassemble 1 (confidence 1.88101e+187)") != std::string::npos);
}

namespace {

/// A small corpus program, copied so that editing it touches nothing. Skipped without one.
struct Copy {
  test::TempDir dir;
  std::optional<lang::LanguageRegistry> languages;
  std::unique_ptr<program::Program> program;
  std::unique_ptr<listing::ListingModel> model;
  std::unique_ptr<edit::Editor> editor;
  std::filesystem::path item_dir;
  /// Changes the copied database before it's opened.
  std::function<void(const std::filesystem::path& item_dir)> prepare;

  [[nodiscard]] bool open(const std::string& project_name = "programs-xtensa-elf-4fd76447", const std::string& path = "/programs-xtensa-elf-4fd76447/O2g/strings.o") {
    const auto& install = test::real_ghidra();
    const char* env = std::getenv("GERYON_CORPUS_DIR");
    const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
    const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770" / (project_name + ".gpr");
    if (!install || !std::filesystem::exists(gpr)) return false;
    auto locator = project::Locator::from_path(gpr);
    REQUIRE(locator);
    auto project = project::Project::open(*locator);
    REQUIRE(project);
    const auto [folder, name] = project::split_path(path);
    auto found = (*project)->file_system("idata")->item(folder, name);
    REQUIRE(found);
    item_dir = dir.path() / found->data_dir.filename();
    std::filesystem::copy(found->data_dir, item_dir, std::filesystem::copy_options::recursive);
    if (prepare) prepare(item_dir);
    auto opened = db::Database::open(item_dir, {});
    REQUIRE(opened);
    auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
    REQUIRE(registry);
    languages = std::move(*registry);
    auto read = program::Program::open(std::move(*opened), name, *languages, *install->profile);
    REQUIRE(read);
    program = std::move(*read);
    auto listed = listing::ListingModel::open(*program, listing::ListingModel::default_config(*program));
    REQUIRE(listed);
    model = std::move(*listed);
    auto e = edit::Editor::open(*program, item_dir, {});
    REQUIRE(e);
    editor = std::move(*e);
    editor->use_model(model.get());
    return true;
  }

  [[nodiscard]] std::string entry() const {
    for (const program::Function& f : model->functions().all()) {
      if (!f.external) return f.entry.str();
    }
    return {};
  }

  [[nodiscard]] bool has_label(const std::string& at, const std::string& name) const {
    auto a = parse_address(*program, at);
    for (const auto& s : model->symbols_at(*a)) {
      if (s.name == name) return true;
    }
    return false;
  }
};

}  // namespace

TEST_CASE("a program with an object property map, or a map of a type Ghidra doesn't know, opens") {
  // CodeUnit.setProperty with a Saveable (a script's or a plugin's), a SARIF import and an old
  // program's bookmarks leave an ObjectPropertyMapDB, its columns the Saveable's; a type Ghidra
  // doesn't know is kept as an UnsupportedMapDB (DBPropertyMapManager). Ghidra opens either, and
  // so must the listing and everything else that reads the program's properties.
  std::string entry;
  std::int64_t key = 0;
  {
    Copy first;
    if (!first.open()) return;
    entry = first.entry();
    auto at = parse_address(*first.program, entry);
    REQUIRE(at);
    auto k = first.program->address_map().key_of(*at);
    REQUIRE(k);
    key = *k;
  }
  Copy copy;
  copy.prepare = [&](const std::filesystem::path& item) {
    auto w = db::Writer::open(item);
    REQUIRE(w);
    REQUIRE((*w)->begin());
    const auto column = [](std::string name, db::FieldKind kind) {
      db::Column c;
      c.name = std::move(name);
      c.type.kind = kind;
      c.type.code = static_cast<std::uint8_t>(kind);
      return c;
    };
    const auto string_value = [](std::string text, bool null = false) {
      db::Value v;
      v.kind = db::FieldKind::String;
      v.bytes = std::move(text);
      v.null = null;
      return v;
    };
    const auto int_value = [](db::FieldKind kind, std::int64_t n) {
      db::Value v;
      v.kind = kind;
      v.integer = n;
      return v;
    };
    if ((*w)->find_table("Properties") == nullptr) {
      db::Schema s;
      s.key_name = "Name";
      s.key.kind = db::FieldKind::String;
      s.key.code = static_cast<std::uint8_t>(db::FieldKind::String);
      s.columns = {column("Type", db::FieldKind::Byte), column("Object Class", db::FieldKind::String), column("Version", db::FieldKind::Int)};
      REQUIRE((*w)->create_table("Properties", std::move(s)));
    }
    const auto add_map = [&](const std::string& name, int type, std::optional<std::string> class_name, std::vector<db::Column> columns) {
      db::Record row;
      row.key = string_value(name);
      row.values = {int_value(db::FieldKind::Byte, type), string_value(class_name.value_or(""), !class_name), int_value(db::FieldKind::Int, 0)};
      REQUIRE((*w)->put("Properties", row));
      db::Schema s;
      s.key_name = "Address";
      s.columns = std::move(columns);
      const std::size_t width = s.columns.size();
      REQUIRE((*w)->create_table("Property Map - " + name, std::move(s)));
      db::Record value;
      value.key = int_value(db::FieldKind::Long, key);
      for (std::size_t i = 0; i < width; ++i) value.values.push_back(int_value(db::FieldKind::Int, static_cast<std::int64_t>(i) + 3));
      REQUIRE((*w)->put("Property Map - " + name, value));
    };
    // SaveablePoint's two ints, as ObjectStorageAdapterDB lays them out.
    add_map("Placed", 4, "ghidra.util.SaveablePoint", {column("Field0", db::FieldKind::Int), column("Field1", db::FieldKind::Int)});
    add_map("Strange", 9, std::nullopt, {column("Value", db::FieldKind::Int)});
    REQUIRE((*w)->commit("maps"));
    REQUIRE((*w)->save(item));
  };
  REQUIRE(copy.open());
  auto values = copy.program->property_values();
  REQUIRE(values);
  const auto find = [&](std::string_view map) -> const program::PropertyValue* {
    for (const program::PropertyValue& v : *values) {
      if (v.map == map) return &v;
    }
    return nullptr;
  };
  const program::PropertyValue* placed = find("Placed");
  REQUIRE(placed != nullptr);
  CHECK(placed->kind == program::PropertyValue::Object);
  CHECK(placed->class_name == "ghidra.util.SaveablePoint");
  CHECK(placed->address.str() == entry);
  const program::PropertyValue* strange = find("Strange");
  REQUIRE(strange != nullptr);
  CHECK(strange->kind == program::PropertyValue::Object);
  CHECK(strange->class_name.empty());
  CHECK(strange->address.str() == entry);
}

TEST_CASE("one step, all or nothing") {
  Copy copy;
  if (!copy.open()) return;
  const std::string entry = copy.entry();
  REQUIRE_FALSE(entry.empty());
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};

  SUBCASE("a failed item undoes the ones before it") {
    ChangeSet cs;
    cs.items.push_back(item("create_label", {{"address", text(entry)}, {"name", text("cs_first")}}));
    cs.items.push_back(item("rename", {{"address", text(entry)}, {"name", text("no_such_symbol")}, {"new_name", text("x")}}));
    auto r = apply(target, cs);
    REQUIRE_FALSE(r);
    CHECK(r.error().message.starts_with("item 2 (rename)"));
    CHECK_FALSE(copy.has_label(entry, "cs_first"));
    CHECK_FALSE(copy.editor->can_undo());
  }

  SUBCASE("what applied is one step of undo") {
    ChangeSet cs;
    cs.label = "Two labels";
    cs.items.push_back(item("create_label", {{"address", text(entry)}, {"name", text("cs_one")}}));
    cs.items.push_back(item("create_label", {{"address", text(entry)}, {"name", text("cs_two")}}));
    auto r = apply(target, cs);
    REQUIRE(r);
    CHECK(r->applied == 2);
    CHECK(copy.has_label(entry, "cs_one"));
    CHECK(copy.has_label(entry, "cs_two"));
    REQUIRE(copy.editor->undo());
    copy.model->apply(copy.editor->changes());
    CHECK_FALSE(copy.has_label(entry, "cs_one"));
    CHECK_FALSE(copy.has_label(entry, "cs_two"));
    CHECK_FALSE(copy.editor->can_undo());
  }

  SUBCASE("an item that finds things changed is stale") {
    ChangeSet cs;
    Item stale = item("create_label", {{"address", text(entry)}, {"name", text("cs_stale")}});
    stale.expect = {{"function", Value::boolean(false)}};
    cs.items.push_back(stale);
    auto r = apply(target, cs);
    REQUIRE_FALSE(r);
    CHECK(r.error().message.find("stale: expected function none") != std::string::npos);
    cs.items[0].expect = {{"function", Value::boolean(true)}, {"code_unit", text("instruction")}};
    CHECK(apply(target, cs));
  }

  SUBCASE("a step each, going on past what fails") {
    ChangeSet cs;
    cs.items.push_back(item("create_label", {{"address", text(entry)}, {"name", text("cs_a")}}));
    cs.items.push_back(item("delete", {{"address", text(entry)}, {"name", text("not_there")}}));
    cs.items.back().n = 12;
    cs.items.push_back(item("create_label", {{"address", text(entry)}, {"name", text("cs_b")}}));
    ApplyOptions options;
    options.steps = ApplyOptions::Steps::Each;
    options.keep_going = true;
    auto r = apply(target, cs, options);
    REQUIRE(r);
    CHECK(r->applied == 2);
    REQUIRE(r->failures.size() == 1);
    CHECK(r->failures[0].n == 12);
    CHECK(copy.has_label(entry, "cs_a"));
    CHECK(copy.has_label(entry, "cs_b"));
  }
}

TEST_CASE("provenance records are kept in the program, merged by what they're about, and say a name's AI state") {
  Copy copy;
  if (!copy.open()) return;
  const std::string entry = copy.entry();
  REQUIRE_FALSE(entry.empty());
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  const program::Address at = *parse_address(*copy.program, entry);
  const auto function_symbol = [&]() -> listing::ListingModel::StoredSymbol {
    for (const auto& s : copy.model->symbols_at(at)) {
      if (s.function) return s;
    }
    FAIL("no function symbol at the entry");
    return {};
  };
  const std::string old_name = function_symbol().name;
  const std::int64_t id = function_symbol().id;
  const auto record = [&](std::string name, bool reviewed) {
    program::ProvenanceRecord r;
    r.ai = true;
    r.reviewed = reviewed;
    r.hash = program::content_hash(name);
    r.model = "mock-model";
    r.profile = "local";
    r.run = "run-1";
    r.confidence = 79;
    r.reason = "prints a report";
    r.previous = old_name;
    return text(r.to_json());
  };

  // An AI's rename, with its record, in one step.
  ChangeSet cs;
  cs.label = "AI: name the function";
  Item rename = item("rename", {{"address", text(entry)}, {"name", text(old_name)}, {"new_name", text("report_size")}});
  rename.source = Source::Ai;
  cs.items.push_back(rename);
  cs.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text(program::about_name(id))}, {"record", record("report_size", false)}}));
  cs.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text("comment:plate")}, {"record", record("A summary.", false)}}));
  REQUIRE(apply(target, cs));
  CHECK(function_symbol().name == "report_size");
  CHECK(function_symbol().provenance == program::Provenance::AiUnreviewed);
  // Both records are in the one row, as a string map Ghidra keeps.
  const program::ProvenanceRecords& records = copy.model->provenance_records();
  REQUIRE(records.at(at) != nullptr);
  CHECK(records.at(at)->size() == 2);
  const program::ProvenanceRecord* kept = records.find(at, program::about_name(id));
  REQUIRE(kept != nullptr);
  CHECK(kept->ai);
  CHECK(kept->confidence == 79);
  CHECK(kept->previous == old_name);
  CHECK(kept->reason == "prints a report");
  auto stored = copy.editor->property(at, program::kProvenanceMap);
  REQUIRE(stored);
  REQUIRE(stored->has_value());
  CHECK((*stored)->kind == program::PropertyValue::String);
  CHECK((*stored)->text.find("\"comment:plate\"") != std::string::npos);
  CHECK(copy.program->db().find_table(program::kProvenanceTable) != nullptr);

  // Accepted in review: the same name, reviewed.
  ChangeSet accept;
  accept.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text(program::about_name(id))}, {"record", record("report_size", true)}}));
  REQUIRE(apply(target, accept));
  CHECK(function_symbol().provenance == program::Provenance::AiReviewed);
  CHECK(copy.model->provenance_records().at(at)->size() == 2);

  // A person's rename moves the name on from what the record says: it's theirs.
  ChangeSet mine;
  mine.items.push_back(item("rename", {{"address", text(entry)}, {"name", text("report_size")}, {"new_name", text("print_report")}}));
  REQUIRE(apply(target, mine));
  CHECK(function_symbol().provenance == program::Provenance::Human);
  // Undo brings the AI's name, and its state, back.
  REQUIRE(copy.editor->undo());
  copy.model->apply(copy.editor->changes());
  CHECK(function_symbol().name == "report_size");
  CHECK(function_symbol().provenance == program::Provenance::AiReviewed);

  // Forgetting the records takes the row away when none is left. A name marked AI with no record
  // waits for nobody: there's nothing to list for it in Review.
  ChangeSet forget;
  forget.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text(program::about_name(id))}, {"record", Value()}}));
  forget.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text("comment:plate")}, {"record", Value()}}));
  REQUIRE(apply(target, forget));
  CHECK(copy.model->provenance_records().at(at) == nullptr);
  CHECK_FALSE(copy.editor->property(at, program::kProvenanceMap)->has_value());
  CHECK(function_symbol().provenance == program::Provenance::AiReviewed);

  // What isn't a record is refused, and a row that isn't JSON doesn't stop the program loading.
  ChangeSet bad;
  bad.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text("data")}, {"record", text("[1, 2]")}}));
  CHECK_FALSE(apply(target, bad));
  ChangeSet garbage;
  garbage.items.push_back(item("prop_set", {{"address", text(entry)}, {"map", text(std::string(program::kProvenanceMap))}, {"kind", text("string")}, {"value", text("{not json")}}));
  REQUIRE(apply(target, garbage));
  CHECK(copy.model->provenance_records().at(at) == nullptr);
  CHECK(program::ProvenanceRecords::load(*copy.program)->all().empty());
  ChangeSet over;
  over.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text("data")}, {"record", record("x", false)}}));
  REQUIRE(apply(target, over));
  CHECK(copy.model->provenance_records().at(at)->size() == 1);

  // A record given no hash takes the item's as the step before it left it; a person's edit
  // makes it theirs.
  ChangeSet comment;
  comment.items.push_back(item("comment", {{"address", text(entry)}, {"kind", text("PLATE")}, {"text", text("Prints a report of n.")}}));
  comment.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text("comment:plate")}, {"record", text(R"({"ai": true, "model": "m"})")}}));
  REQUIRE(apply(target, comment));
  CHECK(copy.model->provenance_records().find(at, "comment:plate")->hash == program::content_hash("Prints a report of n."));
  CHECK(listing::recorded_provenance(*copy.model, at, "comment:plate") == program::Provenance::AiUnreviewed);
  CHECK(listing::provenance_content(*copy.model, at, "comment:plate") == "Prints a report of n.");
  CHECK(listing::provenance_content(*copy.model, at, program::about_name(id)) == function_symbol().name);
  CHECK(listing::provenance_content(*copy.model, at, "signature").has_value());
  CHECK_FALSE(listing::provenance_content(*copy.model, at, "comment:sideways"));
  ChangeSet edited;
  edited.items.push_back(item("comment", {{"address", text(entry)}, {"kind", text("PLATE")}, {"text", text("Prints a report.")}}));
  REQUIRE(apply(target, edited));
  CHECK_FALSE(listing::recorded_provenance(*copy.model, at, "comment:plate"));
  // Nothing to be of is an error.
  ChangeSet nothing;
  nothing.items.push_back(item("provenance_set", {{"address", text(entry)}, {"about", text("comment:post")}, {"record", text(R"({"ai": true})")}}));
  CHECK_FALSE(apply(target, nothing));
}

namespace {

Value member(std::string type, std::string name, Value::Object more = {}) {
  Value::Object m{{"type", text(std::move(type))}, {"name", text(std::move(name))}};
  for (auto& f : more) m.push_back(std::move(f));
  return Value::object(std::move(m));
}

Item pair_type(std::string comment) {
  return item("type_define", {{"kind", text("struct")},
                              {"path", text("/T/Pair")},
                              {"members", Value::list({member("dword", "first"), member("word", "second", {{"comment", text(std::move(comment))}}),
                                                       member("string", "tag", {{"length", Value::integer(3)}})})}});
}

}  // namespace

TEST_CASE("types resolve as the DataTypeManager resolves them") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);

  auto made = applier.apply(pair_type("low half"));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  REQUIRE(made->as_text() != nullptr);
  CHECK(*made->as_text() == "/T/Pair");
  // The same again is the same type; anything else at its path is a .conflict.
  auto same = applier.apply(pair_type("low half"));
  REQUIRE(same);
  CHECK(*same->as_text() == "/T/Pair");
  auto other = applier.apply(pair_type("the other half"));
  REQUIRE(other);
  CHECK(*other->as_text() == "/T/Pair.conflict");

  // Laid out as StructureDataType.add lays it out.
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const program::DataTypeRecord* pair = nullptr;
  for (const program::DataTypeRecord& t : types->all()) {
    if (types->path(t.id) == "/T/Pair") pair = &t;
  }
  REQUIRE(pair != nullptr);
  CHECK(pair->kind == program::TypeKind::Composite);
  CHECK(types->length(pair->id) == 9);
  CHECK(pair->num_components == 3);
  CHECK(pair->packing < 0);
  REQUIRE(pair->components.size() == 3);
  CHECK(pair->components[1].offset == 4);
  CHECK(pair->components[1].comment == "low half");
  CHECK(pair->components[2].offset == 6);
  CHECK(pair->components[2].length == 3);

  // Enum values come by value, then name, and have to fit.
  auto color = applier.apply(item("type_define", {{"kind", text("enum")},
                                                  {"path", text("/T/Color")},
                                                  {"length", Value::integer(1)},
                                                  {"values", Value::list({Value::object({{"name", text("RED")}, {"value", Value::integer(2)}}),
                                                                          Value::object({{"name", text("GREEN")}, {"value", Value::integer(1)}})})}}));
  REQUIRE(color);
  CHECK(*color->as_text() == "/T/Color");
  auto wide = applier.apply(item("type_define", {{"kind", text("enum")},
                                                {"path", text("/T/Wide")},
                                                {"length", Value::integer(1)},
                                                {"values", Value::list({Value::object({{"name", text("BIG")}, {"value", Value::integer(300)}})})}}));
  CHECK_FALSE(wide);

  // A function definition's comment is part of what's compared (isEquivalentSignature).
  const auto function = [&](const char* description) {
    Value::Object fields{{"kind", text("function")}, {"path", text("/T/Callback")}};
    if (description != nullptr) fields.push_back({"description", text(description)});
    auto r = applier.apply(item("type_define", std::move(fields)));
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
    return *r->as_text();
  };
  CHECK(function("called back") == "/T/Callback");
  CHECK(function("called back") == "/T/Callback");
  CHECK(function("called forward") == "/T/Callback.conflict");
  CHECK(function(nullptr) == "/T/Callback.conflict1");

  // Enums compare each value (EnumDB.isEquivalent), in getNames' order whatever order they came in.
  const auto light = [&](std::vector<std::pair<std::string, std::int64_t>> values) {
    Value::List list;
    for (auto& [name, value] : values) list.push_back(Value::object({{"name", text(name)}, {"value", Value::integer(value)}}));
    auto r = applier.apply(item("type_define", {{"kind", text("enum")}, {"path", text("/T/Light")}, {"length", Value::integer(1)}, {"values", Value::list(std::move(list))}}));
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
    return *r->as_text();
  };
  CHECK(light({{"ON", 1}, {"OFF", 0}}) == "/T/Light");
  CHECK(light({{"OFF", 0}, {"ON", 1}}) == "/T/Light");
  CHECK(light({{"OFF", 0}, {"ON", 2}}) == "/T/Light.conflict");

  // A packed union is laid out as UnionDB.repack lays it out: its longest member, aligned.
  auto packed = applier.apply(item("type_define", {{"kind", text("union")},
                                                  {"path", text("/T/Either")},
                                                  {"packing", Value::integer(0)},
                                                  {"members", Value::list({member("byte", "b"), member("dword", "d"), member("byte[5]", "five")})}}));
  REQUIRE_MESSAGE(packed, (packed ? "" : packed.error().to_string()));
  auto after = program::DataTypeManager::load(*copy.program);
  REQUIRE(after);
  const program::DataTypeRecord* either = nullptr;
  for (const program::DataTypeRecord& t : after->all()) {
    if (after->path(t.id) == "/T/Either") either = &t;
  }
  REQUIRE(either != nullptr);
  CHECK(either->is_union);
  CHECK(after->length(either->id) == 8);
  CHECK(after->alignment(either->id) == 4);
}

TEST_CASE("data goes where DataUtilities would put it") {
  Copy copy;
  if (!copy.open()) return;
  // Somewhere initialized, not code, with nothing defined yet.
  std::string at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!b.initialized() || (b.flags & program::MemoryBlock::Execute) != 0 || b.length < 32) continue;
    bool clear = true;
    for (std::uint64_t o = 0; o < 16 && clear; ++o) clear = !copy.model->defined_unit({b.start.space, b.start.offset + o});
    if (clear) {
      at = b.start.str();
      break;
    }
  }
  if (at.empty()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("create_data", {{"address", text(at)}, {"type", text("undefined4")}})));
  // Listing.createData won't go over it; clearing undefined data will.
  CHECK_FALSE(applier.apply(item("create_data", {{"address", text(at)}, {"type", text("qword")}})));
  auto over = applier.apply(item("create_data", {{"address", text(at)}, {"type", text("qword")}, {"clear", text("undefined")}}));
  REQUIRE_MESSAGE(over, (over ? "" : over.error().to_string()));
  CHECK(copy.model->data_type_at(*parse_address(*copy.program, at)) == "qword");
  // Defined data in the way doesn't go, even of the same type (which is why loaders look first);
  // clearing all of it, the same type just stays.
  CHECK_FALSE(applier.apply(item("create_data", {{"address", text(at)}, {"type", text("qword")}, {"clear", text("undefined")}})));
  CHECK_FALSE(applier.apply(item("create_data", {{"address", text(at)}, {"type", text("dword")}, {"clear", text("undefined")}})));
  CHECK(applier.apply(item("create_data", {{"address", text(at)}, {"type", text("qword")}, {"clear", text("all")}})));
  CHECK(applier.apply(item("create_data", {{"address", text(at)}, {"type", text("dword")}, {"clear", text("all")}})));
  CHECK(copy.model->data_type_at(*parse_address(*copy.program, at)) == "dword");
}

TEST_CASE("Make Table and Disassemble over address tables are ops, a step each as the analysis takes them") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-a1d19e67", "/programs-x86_64-linux-gnu-a1d19e67/O0g-static/hello")) return;
  search::Scope all;
  all.regions = search::Regions::All;
  analysis::TableQuery q;
  auto found = analysis::find_address_tables(*copy.model, q, all, 100000);
  REQUIRE(found);
  (*found)->run();
  // Tables that start where nothing's defined yet.
  std::vector<program::Address> tops;
  for (const search::Match& m : (*found)->results().matches) {
    if (!copy.model->defined_unit(m.address) && tops.size() < 2) tops.push_back(m.address);
  }
  if (tops.empty()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  Value::List list;
  for (const program::Address& a : tops) list.push_back(Value::object({{"address", text(a.str())}}));
  // Each table's pointers in its own step, nested in nothing: it once failed as a transaction
  // inside the item's.
  auto made = applier.apply(item("address_table_make", {{"tops", Value::list(list)}, {"auto_label", Value::boolean(true)}}));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  for (const program::Address& a : tops) {
    const auto type = copy.model->data_type_at(a);
    REQUIRE(type);
    CHECK(type->find('*') != std::string::npos);
  }
  // A top that isn't a table now is left alone, as Ghidra's model leaves it.
  Value::List stale{Value::object({{"address", text(copy.program->blocks().front().start.str())}})};
  CHECK(applier.apply(item("address_table_make", {{"tops", Value::list(stale)}, {"minimum_length", Value::integer(1000)}})));
  // Disassemble runs as the analysis's steps too.
  auto disassembled = applier.apply(item("address_table_disassemble", {{"tops", Value::list(list)}}));
  CHECK_MESSAGE(disassembled, (disassembled ? "" : disassembled.error().to_string()));
}

TEST_CASE("a terminated string given a length still runs to its terminator, as getNullTerminatedLength measures it") {
  Copy copy;
  if (!copy.open()) return;
  std::string at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!b.initialized() || (b.flags & program::MemoryBlock::Execute) != 0 || b.length < 32) continue;
    bool clear = true;
    for (std::uint64_t o = 0; o < 16 && clear; ++o) clear = !copy.model->defined_unit({b.start.space, b.start.offset + o});
    if (clear) {
      at = b.start.str();
      break;
    }
  }
  if (at.empty()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // "ab", a terminator, then more: given six bytes, it's three, as Ghidra makes it.
  REQUIRE(applier.apply(item("write_bytes", {{"address", text(at)}, {"hex", Value::bytes({'a', 'b', 0, 'c', 'd', 0})}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(at)}, {"type", text("TerminatedCString")}, {"length", Value::integer(6)}})));
  const auto made = copy.model->defined_unit(*parse_address(*copy.program, at));
  REQUIRE(made);
  CHECK(made->last.offset - made->first.offset + 1 == 3);
}

TEST_CASE("a function made with its body given over one of an address fixes that one up, as handleExistingFunction does") {
  Copy copy;
  if (!copy.open()) return;
  // A function whose code runs on past its entry, taken away and made again over its entry alone:
  // the placeholder CreateFunctionCmd's handleExistingFunction fixes up (fixupFunctionBody).
  const program::Function* chosen = nullptr;
  for (const program::Function& f : copy.model->functions().all()) {
    if (f.external || f.thunked || f.body.size() != 1 || f.body.front().second.offset - f.body.front().first.offset < 8) continue;
    chosen = &f;
    break;
  }
  REQUIRE(chosen != nullptr);
  const program::Address entry = chosen->entry;
  const std::vector<std::pair<program::Address, program::Address>> flow = chosen->body;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("function_remove", {{"entry", text(entry.str())}})));
  REQUIRE(applier.apply(item("function_create", {{"entry", text(entry.str())}, {"last", text(entry.str())}})));
  const program::Address past{entry.space, flow.front().second.offset + 0x100};
  auto made = applier.apply(item("function_create_body",
                                 {{"entry", text(entry.str())}, {"body", Value::list({Value::object({{"address", text(entry.str())}, {"end", text(past.str())}})})}}));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  CHECK(made->as_int() == std::nullopt);  // no new function, as getFunction() is null
  const program::Function* fixed = copy.model->function_at(entry);
  REQUIRE(fixed != nullptr);
  CHECK(fixed->body == flow);  // its flow, not the body given
  // Now of more than an address, it stays as it is (handleExistingFunction, recreateFunction
  // false).
  auto again = applier.apply(item("function_create_body",
                                  {{"entry", text(entry.str())}, {"body", Value::list({Value::object({{"address", text(entry.str())}, {"end", text(past.str())}})})}}));
  REQUIRE_MESSAGE(again, (again ? "" : again.error().to_string()));
  CHECK(again->as_int() == std::nullopt);
  REQUIRE(copy.model->function_at(entry) != nullptr);
  CHECK(copy.model->function_at(entry)->body == flow);
}

TEST_CASE("a label made primary over a function names the function") {
  Copy copy;
  if (!copy.open()) return;
  const std::string entry = copy.entry();
  REQUIRE_FALSE(entry.empty());
  std::string old_name;
  for (const auto& s : copy.model->symbols_at(*parse_address(*copy.program, entry))) {
    if (s.function) old_name = s.name;
  }
  REQUIRE_FALSE(old_name.empty());
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("create_label", {{"address", text(entry)}, {"name", text("promoted")}})));
  auto r = applier.apply(item("set_primary_label", {{"address", text(entry)}, {"name", text("promoted")}}));
  REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
  bool function_renamed = false, old_kept = false;
  for (const auto& s : copy.model->symbols_at(*parse_address(*copy.program, entry))) {
    function_renamed = function_renamed || (s.function && s.name == "promoted");
    old_kept = old_kept || (!s.function && s.name == old_name);
  }
  CHECK(function_renamed);
  CHECK(old_kept);
}

TEST_CASE("a global with only a dynamic name takes another as a stored label, and its own as nothing; one the C hasn't, none (convertDynamicSymbol)") {
  // apply-check found both: Ghidra renames DAT_00120018 (getPrimarySymbol's dynamic symbol), and
  // after an IAT pointer is retyped to long its decompile has no global there to apply to.
  Copy copy;
  if (!copy.open("extdebug-aarch64-linux-gnu-37f54aad", "/shortid/structs")) return;
  const auto& install = test::real_ghidra();
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install, tool).path.value_or(std::filesystem::path());
  }
  REQUIRE_FALSE(binary.empty());
  decomp::DecompilerPool::Options pool_options;
  pool_options.binary = binary;
  pool_options.processes = 1;
  auto pool = decomp::DecompilerPool::open(*copy.model, pool_options);
  REQUIRE(pool);
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  target.decompile = [&](program::Address entry) -> Result<decomp::DecodedFunction> {
    const program::Function* f = copy.model->function_at(entry);
    if (f == nullptr) return fail(Errc::NotFound, "no function at " + entry.str());
    std::optional<Result<decomp::Decompiled>> done;
    (*pool)->submit(*f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> r) { done = std::move(r); });
    (*pool)->wait();
    if (!done || !*done) return fail(Errc::Internal, "the decompile failed");
    if ((*done)->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, (*done)->error);
    return decomp::decode_function(decomp::Ids(copy.program->profile()), copy.program->addresses(), (*done)->output);
  };
  // A function whose C has a global that only has a dynamic name.
  std::optional<program::Address> entry, dynamic;
  for (const program::Function& f : copy.model->functions().all()) {
    if (f.external || f.thunked || !copy.model->is_instruction(f.entry)) continue;
    auto high = target.decompile(f.entry);
    if (!high || !high->tree) continue;
    for (const decomp::HighVariable& v : high->tree->variables) {
      if (v.kind != decomp::HighVariable::Kind::Global) continue;
      const auto at = decomp::global_address(*high->tree, v);
      if (at && copy.model->primary_symbol(*at) == nullptr && copy.model->has_dynamic_symbol(*at) && copy.model->function_at(*at) == nullptr) {
        entry = f.entry;
        dynamic = at;
        break;
      }
    }
    if (dynamic) break;
  }
  REQUIRE(dynamic);
  const std::string old_name = copy.model->dynamic_name(*dynamic);
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  auto rename = [&](program::Address at, const std::string& name) {
    Item i = item("high_apply", {{"entry", text(entry->str())}, {"global", text(at.str())}, {"new_name", text(name)}});
    i.source = Source::Imported;
    return applier.apply(i);
  };
  // Its own name again: still dynamic, nothing stored.
  auto same = rename(*dynamic, old_name);
  REQUIRE_MESSAGE(same, (same ? "" : same.error().to_string()));
  CHECK(copy.model->primary_symbol(*dynamic) == nullptr);
  CHECK(copy.model->has_dynamic_symbol(*dynamic));
  // Another: a primary label of the global namespace, of the item's source.
  auto other = rename(*dynamic, "taken_name");
  REQUIRE_MESSAGE(other, (other ? "" : other.error().to_string()));
  const program::Symbol* made = copy.model->primary_symbol(*dynamic);
  REQUIRE(made != nullptr);
  CHECK(made->stored_name == "taken_name");
  CHECK(made->parent == 0);
  CHECK(made->source == copy.editor->imported_source());
  CHECK_FALSE(copy.model->has_dynamic_symbol(*dynamic));
  // Where the C has no global, there's nothing to apply to, and nothing changes.
  program::Address elsewhere = *entry;
  elsewhere.offset += 1;
  auto none = rename(elsewhere, "nowhere");
  REQUIRE_FALSE(none);
  CHECK(none.error().message.ends_with("the decompiler has no global at " + elsewhere.str()));
  CHECK(copy.model->primary_symbol(elsewhere) == nullptr);
}

TEST_CASE("a C prototype is parsed and applied as a TYPEINFO_CMT is") {
  Copy copy;
  if (!copy.open()) return;
  const std::string entry = copy.entry();
  REQUIRE_FALSE(entry.empty());
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto prototype = [&](const std::string& text) -> std::pair<std::string, bool> {
    auto r = applier.apply(item("function_prototype", {{"entry", Value::text(entry)}, {"text", Value::text(text)}}));
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
    const Value* outcome = r->find("outcome");
    const Value* unsupported = r->find("unsupported");
    REQUIRE(outcome != nullptr);
    REQUIRE(unsupported != nullptr);
    return {*outcome->as_text(), *unsupported->as_bool()};
  };
  const auto params = [&] {
    std::vector<std::string> out;
    const program::Function* f = copy.model->function_at(*parse_address(*copy.program, entry));
    REQUIRE(f != nullptr);
    for (const program::Variable& v : f->params) out.push_back(v.name);
    return out;
  };

  // Applied: the parameters as written, a struct reference made an empty placeholder.
  CHECK(prototype("int probe(int a, struct Nowhere * b, ...)") == std::pair<std::string, bool>{"applied", false});
  CHECK(params() == std::vector<std::string>{"a", "b"});
  const program::Function* f = copy.model->function_at(*parse_address(*copy.program, entry));
  CHECK(f->varargs());
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  CHECK(std::ranges::any_of(types->all(), [&](const program::DataTypeRecord& t) { return types->path(t.id) == "/Nowhere" && t.packing == 0; }));
  // CParser's rejections: a convention that isn't a keyword, an unnamed varargs list, array syntax.
  CHECK(prototype("void __thiscall probe(int a)") == std::pair<std::string, bool>{"unparsed", false});
  CHECK(prototype("int probe(...)") == std::pair<std::string, bool>{"unparsed", false});
  CHECK(prototype("char[4] probe(void)") == std::pair<std::string, bool>{"unparsed", false});
  // A body is outside the prototype subset, though Ghidra takes one.
  CHECK(prototype("int probe(int x) { return x; }") == std::pair<std::string, bool>{"unparsed", true});
  // A duplicate name fails the apply, which keeps what it did before.
  CHECK(prototype("unsigned __int64 probe(int a, int a)") == std::pair<std::string, bool>{"failed", false});
  CHECK(params() == std::vector<std::string>{"a", "b"});
  f = copy.model->function_at(*parse_address(*copy.program, entry));
  auto after = program::DataTypeManager::load(*copy.program);
  REQUIRE(after);
  CHECK(after->name(f->return_type) == "ulonglong");
  // void alone is no parameters, and a qualifier word as a name leaves the parameter unnamed.
  CHECK(prototype("void probe(void)") == std::pair<std::string, bool>{"applied", false});
  CHECK(params().empty());
  CHECK(prototype("void probe(int packed)") == std::pair<std::string, bool>{"applied", false});
  REQUIRE(params().size() == 1);
  CHECK(params()[0].starts_with("param_"));
  // Nesting Java would overflow its stack on is refused, not followed down.
  CHECK(prototype("int probe(int a[" + std::string(20000, '(') + "1" + std::string(20000, ')') + "])").first == "unparsed");
  const auto repeat = [](std::string_view s, int n) {
    std::string out;
    for (int i = 0; i < n; ++i) out += s;
    return out;
  };
  // However the nesting is made: a run of dimensions, or runs of pointers and dimensions together.
  CHECK(prototype("int probe(int a" + repeat("[1]", 20000) + ")") == std::pair<std::string, bool>{"unparsed", true});
  CHECK(prototype("int probe(int (" + std::string(300, '*') + "a" + repeat("[1]", 300) + "))") == std::pair<std::string, bool>{"unparsed", true});
  // A new definition's real pointers wait for the resolve that made it (queuePostResolve): the
  // pointer to the definition comes before the pointer its parameter puts off.
  CHECK(prototype("void probe(void (*cb)(struct Queued * q))") == std::pair<std::string, bool>{"applied", false});
  {
    auto loaded = program::DataTypeManager::load(*copy.program);
    REQUIRE(loaded);
    std::int64_t to_definition = 0, to_struct = 0;
    for (const program::DataTypeRecord* t : loaded->listed()) {
      const std::string path = loaded->path(t->id);
      if (path == "/functions/cb *") to_definition = t->id;
      if (path == "/Queued *") to_struct = t->id;
    }
    REQUIRE(to_definition != 0);
    REQUIRE(to_struct != 0);
    CHECK(to_definition < to_struct);
  }
  // Comparing a definition with the program's makes nothing (isEquivalent): the .conflict's real
  // pointers come as postPointerResolve makes them, its parameter's before its return's.
  CHECK(prototype("void probe(struct Ra * (*cbx)(struct Pa * p))") == std::pair<std::string, bool>{"applied", false});
  CHECK(prototype("void probe(struct Rb * (*cbx)(struct Pb * p))") == std::pair<std::string, bool>{"applied", false});
  {
    auto loaded = program::DataTypeManager::load(*copy.program);
    REQUIRE(loaded);
    std::int64_t returned = 0, parameter = 0;
    bool conflict = false;
    for (const program::DataTypeRecord* t : loaded->listed()) {
      const std::string path = loaded->path(t->id);
      if (path == "/Rb *") returned = t->id;
      if (path == "/Pb *") parameter = t->id;
      if (path == "/functions/cbx.conflict") conflict = true;
    }
    CHECK(conflict);
    REQUIRE(returned != 0);
    REQUIRE(parameter != 0);
    CHECK(parameter < returned);
  }
  // What the prototype fuzzer found (tests/fuzz/regressions/prototype_fuzz): a parameter whose
  // function returns the pointer that's made to point to it. Java's makes a definition that
  // points to itself; the port's types can't hold one, so it's refused.
  CHECK(prototype("void tl_af4(int (*ti(n)), int (*)(int))") == std::pair<std::string, bool>{"unparsed", true});
  // And its second find: "()" makes the declarator a pointer to the function its parentheses
  // began, which the parameters after make that function's return. Refused for the same reason.
  {
    auto r = applier.apply(item("function_prototype", {{"entry", Value::text(entry)}, {"text", Value::text("void probe(int (()(int)))")}}));
    REQUIRE(r);
    CHECK(*r->find("outcome")->as_text() == "unparsed");
    CHECK(*r->find("message")->as_text() == "outside the prototype subset: a function definition that points to itself");
  }
  // Levels of function pointers, each pointed to before its parameters are read.
  const auto levels = [](int n, int stars) {
    std::string inner = "f";
    for (int i = 0; i < n; ++i) inner = "(" + std::string(static_cast<std::size_t>(stars), '*') + inner + ")(int)";
    return inner;
  };
  CHECK(prototype("int probe(int " + levels(3, 2) + ")") == std::pair<std::string, bool>{"applied", false});
  const auto param_type = [&](std::size_t i) {
    const program::Function* now = copy.model->function_at(*parse_address(*copy.program, entry));
    REQUIRE(now != nullptr);
    REQUIRE(i < now->params.size());
    auto loaded = program::DataTypeManager::load(*copy.program);
    REQUIRE(loaded);
    return loaded->name(now->params[i].type.id);
  };
  // A definition that points to itself on the way, as Java's may, is what Java makes of it (each
  // as Ghidra's CParserUtils.parseSignature and ApplyFunctionSignatureCmd take it). A syntax error
  // after one is the ParseException it is in Java.
  CHECK(prototype("void probe(int (()(int x y)))") == std::pair<std::string, bool>{"unparsed", false});
  CHECK(prototype("void probe(int ((()(int))(char)))") == std::pair<std::string, bool>{"unparsed", false});
  // A pointer pointed back at its own function, then on to the one around it (the shape of
  // signal's): the result doesn't hold itself.
  CHECK(prototype("void probe(int (*sg(char))(int))") == std::pair<std::string, bool>{"applied", false});
  CHECK(param_type(0) == "sg *");
  CHECK(prototype("void probe(int (*sn(n))(int), int x)") == std::pair<std::string, bool>{"applied", false});
  CHECK(param_type(0) == "sn *");
  // A parameter list whose argument points back at its function, followed by another that takes
  // its place; and one that holds itself only in a sizeof, which the result doesn't hold. (In a
  // struct's attributes the lookups find the parse's own definitions by name.)
  CHECK(prototype("void probe(struct _Alignas(sizeof(int (int (*(tq)())(tq)(char)))) Sx9 * s)") == std::pair<std::string, bool>{"applied", false});
  CHECK(param_type(0) == "Sx9 *");
  CHECK(prototype("void probe(struct _Alignas(sizeof(int (*)(int (*(*tg)(int))(tg)))) Sy9 * s)") == std::pair<std::string, bool>{"applied", false});
  CHECK(param_type(0) == "Sy9 *");
  // A named definition made to point to itself, after a parameter points to it: the result holds it.
  CHECK(prototype("void probe(int (*tf)(int), struct _Alignas(sizeof(tf ()(int))) Sz9 *s)") == std::pair<std::string, bool>{"unparsed", true});
  // A result that isn't a function definition is Java's null, however deep it nests (lastDataType
  // here is an array of 400 dimensions: the text's name, as splitFunctionSignature finds it, is x).
  {
    std::string dims;
    for (int i = 0; i < 400; ++i) dims += "[1]";
    CHECK(prototype("int (*y" + dims + ") [ x(0)]") == std::pair<std::string, bool>{"unparsed", false});
  }
  // The name is set before what the result holds counts: Java's setName refuses a tab first.
  CHECK(prototype("void a\tprobe(int (()(int)))") == std::pair<std::string, bool>{"unparsed", false});
  // A parsed definition compared with another asks the other's types first, so the pointers
  // isEquivalentActive marks alternate sides: the second nn isn't the first, and holds _func_7,
  // which points to itself.
  CHECK(prototype("void probe(struct _Alignas(sizeof(int (int (*_func_7)(int), _func_7 * (*_func_7)(int), int (*nn)(_func_7)))) Sw9 * s, int (*nn)(int (()(int))))") ==
        std::pair<std::string, bool>{"unparsed", true});
  // Two definitions that point to themselves through 14 parameters each: Java compares them in
  // every order of those pointers and doesn't finish; the port stops past a limit.
  {
    std::string xs = "X";
    for (int i = 1; i < 14; ++i) xs += ", X";
    const std::string text = "void probe(struct _Alignas(sizeof(int (int (*X)(int), X ()(" + xs + "), int (*X)(int), X ()(" + xs + ")))) Sv9 * s)";
    auto r = applier.apply(item("function_prototype", {{"entry", Value::text(entry)}, {"text", Value::text(text)}}));
    REQUIRE(r);
    CHECK(*r->find("outcome")->as_text() == "unparsed");
    CHECK(*r->find("message")->as_text() == "outside the prototype subset: too costly to compare");
  }
  // A stored or built-in manager's pointer is a PointerDB, which defineAndReplaceFunction's cast
  // to PointerDataType refuses.
  CHECK(prototype("pointer probe(int a)") == std::pair<std::string, bool>{"unparsed", false});
  CHECK(prototype("pointer * probe(void)") == std::pair<std::string, bool>{"unparsed", false});
  // An array's element can't be shorter than 1 (ArrayDataType.validate).
  CHECK(prototype("void probe(void a[])") == std::pair<std::string, bool>{"unparsed", false});
  // An empty "()" after an abstract array leaves ParameterDeclaration the array, settled to a pointer.
  CHECK(prototype("void probe(int [2]())") == std::pair<std::string, bool>{"applied", false});
  CHECK(param_type(0) == "int *");
  // In sizeof, the same leaves the value null, a 0 length.
  CHECK(prototype("void probe(char m[2][sizeof(int [2]())])") == std::pair<std::string, bool>{"applied", false});
  // sizeof clones an array of a built-in manager's type into the program's organization, where
  // wchar_t is Xtensa's 4 bytes, not the default organization's 2. (Straight after a type's name,
  // "[" starts a [[...]] qualifier, which "[2]" isn't, as in Java.)
  CHECK(prototype("void probe(char m[2][sizeof(wchar_t const [2])])") == std::pair<std::string, bool>{"applied", false});
  CHECK(param_type(0) == "char[8] *");
  CHECK(prototype("void probe(char m[2][sizeof(wchar_t[2])])") == std::pair<std::string, bool>{"unparsed", false});
}

TEST_CASE("a loader's stack command sees each of its steps, and is one step of undo") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  std::int64_t before = 0;
  for (const program::Symbol& s : copy.model->symbols().all()) before = std::max(before, s.id);
  std::vector<Value> entries;
  std::vector<program::Address> at;
  for (const program::Function& f : copy.model->functions().all()) {
    if (f.external) continue;
    entries.push_back(Value::object({{"address", text(f.entry.str())}}));
    at.push_back(f.entry);
  }
  REQUIRE_FALSE(entries.empty());
  auto r = applier.apply(item("analysis_command", {{"command", text("function_stack")}, {"entries", Value::list(std::move(entries))}}));
  REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
  CHECK(copy.editor->undo_names() == std::vector<std::string>{"analysis_command"});
  // Forced, with none of its stack variables referenced, a function is analyzed twice: the second
  // pass takes away the locals the first made and makes them again, so their ids are past those.
  std::size_t with_locals = 0;
  for (const program::Address& a : at) {
    const program::Function* f = copy.model->function_at(a);
    REQUIRE(f != nullptr);
    if (f->locals.empty()) continue;
    ++with_locals;
    const auto count = static_cast<std::int64_t>(f->locals.size());
    for (const program::Variable& v : f->locals) CHECK(v.symbol > before + count);
  }
  CHECK(with_locals > 0);
}

TEST_CASE("the dump's namespace records: the global namespace first, then by path, classes told apart") {
  // Symbols are dumped by address, so namespaces, classes and libraries, which have none, are a
  // kind of their own; OracleDump writes the same records.
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("create_namespace", {{"name", text("zeta")}})));
  REQUIRE(applier.apply(item("create_namespace", {{"name", text("Shape")}, {"parent", text("zeta")}, {"class", Value::boolean(true)}})));
  REQUIRE(applier.apply(item("create_namespace", {{"name", text("alpha")}, {"source", text("imported")}})));
  REQUIRE(applier.apply(item("namespace_convert_class", {{"path", text("alpha")}})));
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"namespace"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::vector<std::string> lines;
  std::string line;
  for (int c; (c = std::fgetc(out)) != EOF;) {
    if (c == '\n') {
      lines.push_back(line);
      line.clear();
    } else {
      line += static_cast<char>(c);
    }
  }
  std::fclose(out);
  REQUIRE(lines.size() >= 4);
  CHECK(lines[0] == R"({"t":"namespace","id":0,"name":"Global","path":"Global","kind":"Global","source":"DEFAULT","external":false})");
  std::vector<std::string> ours;
  for (const std::string& l : lines) {
    for (const char* path : {"\"path\":\"alpha\"", "\"path\":\"zeta\"", "\"path\":\"zeta::Shape\""}) {
      if (l.find(path) != std::string::npos) ours.push_back(l);
    }
  }
  REQUIRE(ours.size() == 3);
  // By path: alpha, zeta, zeta::Shape. A converted namespace is a class whose source is ANALYSIS
  // (SymbolManager.convertNamespaceToClass).
  CHECK(ours[0].find(R"("kind":"Class","source":"ANALYSIS")") != std::string::npos);
  CHECK(ours[1].find(R"("name":"zeta","path":"zeta","kind":"Namespace")") != std::string::npos);
  CHECK(ours[2].find(R"("name":"Shape","path":"zeta::Shape","kind":"Class")") != std::string::npos);
}

TEST_CASE("a class's structure for `this` is looked for below the Preferred Root Namespace Category first") {
  // DataTypeUtilities.findExistingClassStruct: findPreferredDataType below the program's preferred
  // root (RecoverClassesFromRTTIScript sets /ClassDataTypes), the parent namespace's path then the
  // class's, before the search by name that prefers the parent's category; and
  // createPlaceholderClassStruct puts a placeholder below the root too. Both lookups: the program's
  // (FunctionManager) and the editor's within a step.
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("create_namespace", {{"name", text("zeta")}})));
  REQUIRE(applier.apply(item("create_namespace", {{"name", text("Shape")}, {"parent", text("zeta")}, {"class", Value::boolean(true)}})));
  auto zeta = copy.editor->find_namespace(0, "zeta");
  REQUIRE((zeta && *zeta));
  auto shape = copy.editor->find_namespace(**zeta, "Shape");
  REQUIRE((shape && *shape));
  const program::Function* f = copy.model->functions().all().empty() ? nullptr : &copy.model->functions().all().front();
  REQUIRE(f != nullptr);
  const program::Address entry = f->entry;
  const std::int64_t id = f->symbol->id;
  REQUIRE(copy.editor->step("Move", [&]() -> Result<void> { return copy.editor->move_symbol(id, **shape); }));

  // The class structure the program and the editor find, as a path.
  const auto found = [&]() {
    auto symbols = program::SymbolTable::load(*copy.program);
    REQUIRE(symbols);
    auto types = program::DataTypeManager::load(*copy.program);
    REQUIRE(types);
    auto functions = program::FunctionManager::load(*copy.program, *symbols, *types);
    REQUIRE(functions);
    const auto at = functions->entries().find(entry);
    REQUIRE(at != functions->entries().end());
    const program::Function* g = at->second;
    const std::optional<program::VarType> t = functions->class_struct(*g);
    const std::string program_side = !t ? "none" : t->kind == program::VarType::Kind::Placeholder ? "placeholder " + t->category + "/" + t->name : program::var_type_path(*types, *t);
    auto now = copy.editor->class_structure(id);
    REQUIRE(now);
    const std::string editor_side =
        !*now ? "none" : (*now)->kind == program::VarType::Kind::Placeholder ? "placeholder " + (*now)->category + "/" + (*now)->name : program::var_type_path(*types, **now);
    CHECK(editor_side == program_side);
    return program_side;
  };
  const auto set_root = [&](const std::string& value) {
    const auto string_type = compat::Profile::lookup(copy.program->profile().option_types, "STRING_TYPE");
    REQUIRE(string_type);
    REQUIRE(copy.editor->step("Option", [&]() -> Result<void> {
      return copy.editor->set_option("Program Information", "Preferred Root Namespace Category", *string_type, value);
    }));
  };

  CHECK(found() == "placeholder /zeta/Shape");
  set_root("/ClassDataTypes");
  CHECK(found() == "placeholder /ClassDataTypes/zeta/Shape");
  set_root("");
  for (const char* path : {"/zeta/Shape", "/ClassDataTypes/zeta/Shape/Shape"}) {
    auto made = applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text(path)}, {"members", Value::list({member("dword", "x")})}}));
    REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  }
  // Without a root, the parent namespace's category wins; with one, below it.
  CHECK(found() == "/zeta/Shape");
  set_root("  /ClassDataTypes ");
  CHECK(found() == "/ClassDataTypes/zeta/Shape/Shape");
  // A root that isn't a category path is ignored, as ProgramDB ignores it.
  set_root("ClassDataTypes");
  CHECK(found() == "/zeta/Shape");
}

TEST_CASE("a class's `this` follows a structure of its name made later, and the Preferred Root Namespace Category changing") {
  // Java works the auto-parameter's type out each time (getAutoDataType); the listing model keeps
  // it, so a structure of the class's name made, and the root option changing, have to reach it.
  Copy copy;
  if (!copy.open("pe-pdb-i686-pc-windows-msvc-e06aedc6", "/O0g/pe_pdb.exe")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto apply = [&](Item i) {
    auto r = applier.apply(std::move(i));
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
  };
  apply(item("create_namespace", {{"name", text("zeta")}}));
  std::vector<program::Address> entries;
  for (const char* cls : {"Shape", "Ring"}) {
    apply(item("create_namespace", {{"name", text(cls)}, {"parent", text("zeta")}, {"class", Value::boolean(true)}}));
    auto zeta = copy.editor->find_namespace(0, "zeta");
    REQUIRE((zeta && *zeta));
    auto ns = copy.editor->find_namespace(**zeta, cls);
    REQUIRE((ns && *ns));
    const program::Function* f = nullptr;
    for (const program::Function& g : copy.model->functions().all()) {
      if (!g.external && !g.thunked && g.symbol != nullptr && std::ranges::find(entries, g.entry) == entries.end()) {
        f = &g;
        break;
      }
    }
    REQUIRE(f != nullptr);
    entries.push_back(f->entry);
    const std::string at = program::ghidra_address_string(f->entry);
    apply(item("move", {{"address", text(at)}, {"name", text(copy.model->symbols().name(*f->symbol))}, {"to_namespace_id", Value::integer(**ns)}}));
    apply(item("function_convention", {{"entry", text(at)}, {"name", text("__thiscall")}}));
  }
  // The model's `this` of the class's function, as a path.
  const auto this_type = [&](std::size_t which) -> std::string {
    const auto it = copy.model->functions().entries().find(entries[which]);
    REQUIRE(it != copy.model->functions().entries().end());
    for (const program::Variable& v : it->second->auto_params) {
      if (v.storage.auto_param == program::VariableStorage::Auto::This) return program::var_type_path(copy.model->types(), v.type);
    }
    return "none";
  };
  const auto set_root = [&](const char* value) {
    apply(item("option_set", {{"list", text("Program Information")}, {"name", text("Preferred Root Namespace Category")}, {"type", text("string")}, {"value", text(value)}}));
  };
  const auto define = [&](const char* path) {
    apply(item("type_define", {{"kind", text("struct")}, {"path", text(path)}, {"members", Value::list({member("dword", "x")})}}));
  };
  constexpr std::size_t kShape = 0, kRing = 1;
  // The root set after the structures: Ring's `this` moves below it.
  define("/zeta/Ring");
  define("/ClassDataTypes/zeta/Ring/Ring");
  CHECK(this_type(kRing) == "/zeta/Ring *");
  set_root("/ClassDataTypes");
  CHECK(this_type(kRing) == "/ClassDataTypes/zeta/Ring/Ring *");
  // A structure below the root made after: Shape's `this` is it now.
  define("/zeta/Shape");
  CHECK(this_type(kShape) == "/zeta/Shape *");
  define("/ClassDataTypes/zeta/Shape/Shape");
  CHECK(this_type(kShape) == "/ClassDataTypes/zeta/Shape/Shape *");
  // The root gone: back to the parent namespace's category.
  set_root("");
  CHECK(this_type(kRing) == "/zeta/Ring *");
  CHECK(this_type(kShape) == "/zeta/Shape *");
}

TEST_CASE("C++ Class Recovery with a PDB keeps the PDB's class structure, its vftable pointer typed where it was a stand-in") {
  // Ghidra's script makes a second structure in /ClassDataTypes; Geryon keeps the PDB's, puts the
  // vftable structures beside it, and types the member at the vftable's offset where the PDB left
  // a stand-in (here the applicator's _padding_), which the default overwrite policy allows.
  Copy copy;
  if (!copy.open("pe-pdb-i686-pc-windows-msvc-2b71532f", "/O2g/pe_pdb_cpp.exe")) return;
  analysis::Manager manager(*copy.editor, *copy.model, test::real_ghidra()->root);
  for (auto& analyzer : analysis::native_analyzers()) manager.add(std::move(analyzer));
  const analysis::Analyzer* recovery = manager.analyzer("C++ Class Recovery");
  REQUIRE(recovery != nullptr);
  manager.schedule_one_time(recovery, copy.model->memory());
  analysis::Monitor monitor;
  REQUIRE(manager.run(monitor).has_value());
  for (const std::string& m : manager.messages()) MESSAGE(m);
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const program::DataTypeRecord* circle = types->listed_named("/pe_pdb_cpp.pdb/geometry/Circle");
  REQUIRE(circle != nullptr);
  REQUIRE_FALSE(circle->components.empty());
  const program::TypeComponent& first = circle->components.front();
  CHECK(first.offset == 0);
  CHECK(first.name == std::optional<std::string>("vftablePtr"));
  CHECK(types->path(first.type) == "/pe_pdb_cpp.pdb/geometry/Circle/Circle_vftable *");
  CHECK(types->length(circle->id) == 32);  // its size kept
  const program::DataTypeRecord* vftable = types->listed_named("/pe_pdb_cpp.pdb/geometry/Circle/Circle_vftable");
  REQUIRE(vftable != nullptr);
  CHECK_FALSE(vftable->components.empty());
  // No second copy of the class.
  CHECK(types->listed_named("/ClassDataTypes/geometry/Circle/Circle") == nullptr);
}

namespace {

/// C++ Class Recovery on a corpus program, run as the one-shot runs it: the classes its
/// records keep, or none where the corpus or the install isn't here. `permissive`: analysis may
/// overwrite imported items, as Ghidra's script does (the oracle's policy). `beyond_ghidra`
/// off: what Geryon does beyond Ghidra's script off (C++ Class Recovery's options), as the oracle runs it.
std::optional<std::vector<analysis::ClassInfo>> recover_gcc_classes(Copy& copy, const std::string& project, const std::string& program, bool permissive = false,
                                                                    bool beyond_ghidra = true) {
  if (!copy.open(project, "/" + project + program)) return std::nullopt;
  analysis::Manager manager(*copy.editor, *copy.model, test::real_ghidra()->root);
  // Roles, members and signatures are the decompiler's, as the one-shot's in the application.
  decomp::DecompilerPool::Options decompiler;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") decompiler.binary = ghidra_env::find_native(*test::real_ghidra(), tool).path.value_or(std::filesystem::path());
  }
  REQUIRE_FALSE(decompiler.binary.empty());
  manager.set_decompiler(std::move(decompiler));
  if (permissive) {
    edit::OverwritePolicy policy;
    policy.analysis.may[static_cast<std::size_t>(edit::ItemState::Imported)] = true;
    manager.set_overwrite_policy(policy);
  }
  for (auto& analyzer : analysis::native_analyzers()) manager.add(std::move(analyzer));
  analysis::Analyzer* recovery = manager.analyzer("C++ Class Recovery");
  REQUIRE(recovery != nullptr);
  if (!beyond_ghidra) {
    recovery->set_option("Lay out virtual inheritance", false);
    recovery->set_option("Keep classes with library bases", false);
  }
  manager.schedule_one_time(recovery, copy.model->memory());
  analysis::Monitor monitor;
  REQUIRE(manager.run(monitor).has_value());
  for (const std::string& m : manager.messages()) MESSAGE(m);
  return analysis::stored_classes(*copy.model);
}

const analysis::ClassInfo* gcc_class(const std::vector<analysis::ClassInfo>& classes, std::string_view path) {
  const auto it = std::ranges::find(classes, path, &analysis::ClassInfo::path);
  return it == classes.end() ? nullptr : &*it;
}

}  // namespace

TEST_CASE("C++ Class Recovery reads a g++ program's typeinfos and vtables: classes, parents and vftables as Ghidra's script finds them") {
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-01e6cb43", "/O2s/cpp_itanium", false, false);
  if (!r) return;
  // What Ghidra's script recovers on it: nine classes (ZooError's base is libstdc++'s, and Sealed's
  // vtable holds a deleted function; Ghidra leaves both out).
  CHECK(r->size() == 9);
  const analysis::ClassInfo* bat = gcc_class(*r, "zoo::Bat");
  const analysis::ClassInfo* mammal = gcc_class(*r, "zoo::Mammal");
  const analysis::ClassInfo* winged = gcc_class(*r, "zoo::Winged");
  REQUIRE(bat != nullptr);
  REQUIRE(mammal != nullptr);
  REQUIRE(winged != nullptr);
  CHECK(bat->parents == std::vector<std::int64_t>{mammal->ns, winged->ns});
  CHECK(bat->multiple_inheritance);
  const analysis::ClassInfo* hidden = gcc_class(*r, "(anonymous_namespace)::Hidden");
  REQUIRE(hidden != nullptr);
  CHECK(hidden->vftables.size() == 1);
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  CHECK(types->listed_named("/ClassDataTypes/ClassTypeInfoStructure") != nullptr);
  CHECK(types->listed_named("/ClassDataTypes/SiClassTypeInfoStructure") != nullptr);
  CHECK(types->listed_named("/ClassDataTypes/VmiClassTypeInfoStructure2") != nullptr);
}

TEST_CASE("C++ Class Recovery on a 32-bit g++ program: pointers read as unsigned, as makeValidOffset takes sign extension back") {
  // Ghidra reads a 32-bit pointer as a sign-extended int and recovers it in the address space;
  // the port threw "Offset is outside the space" at a vtable's negative offset-to-top.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-i686-linux-gnu-434658cf", "/O2s/cpp_itanium", false, false);
  if (!r) return;
  CHECK(r->size() == 9);  // Ghidra's script's
}

TEST_CASE("C++ Class Recovery on a stripped static g++ program: the special typeinfos found by their names' strings, std's classes laid out") {
  // Stripped: the special typeinfos are found through their mangled names in memory and the one
  // pointer to each (a reference and the same direct reference counted once); std::logic_error's
  // structure takes its computed structure's whole length, undefined bytes included.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-01e6cb43", "/O2s-static/cpp_itanium", true);
  if (!r) return;
  CHECK(r->size() == 34);
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const program::DataTypeRecord* logic = types->listed_named("/ClassDataTypes/std/logic_error/logic_error");
  REQUIRE(logic != nullptr);
  CHECK(types->length(logic->id) == 16);
}

TEST_CASE("C++ Class Recovery on a stripped MinGW program: a vftable ends at a referenced address, as at a symbol") {
  // Ghidra's dynamic label at a referenced address stops a vftable's run of function pointers.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-w64-mingw32-bdaef1cd", "/O2s/cpp_itanium.exe");
  if (!r) return;
  CHECK(r->size() == 30);
  const auto& data = copy.model->defined_data();
  const program::AddressSpace* ram = copy.program->addresses().default_space();
  const auto it = data.find(program::Address{ram, 0x140022158});
  REQUIRE(it != data.end());
  CHECK(it->second.length == 8);  // pointer[1], not pointer[25]
}

TEST_CASE("C++ Class Recovery on an ARM g++ program: a Thumb vfunction under a misread string is made a function, as Ghidra's disassembly does") {
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-arm-linux-gnueabihf-f3dc075a", "/O2s/cpp_itanium");
  if (!r) return;
  const analysis::ClassInfo* hidden = gcc_class(*r, "(anonymous_namespace)::Hidden");
  REQUIRE(hidden != nullptr);
  REQUIRE(hidden->vftables.size() == 1);
  CHECK(hidden->vftables.front().slots.size() == 5);
}

TEST_CASE("C++ Class Recovery leaves out a load the decompiler reached past the function's end (removePcodeOpsNotInFunction)") {
  // FUN_00418ea0 throws __concurrence_lock_error; the decompiler runs on past __cxa_throw into
  // the next function, whose load isn't this one's: it stays indeterminate, not a destructor.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-i686-w64-mingw32-17f8d32c", "/O2s/cpp_itanium.exe");
  if (!r) return;
  const analysis::ClassInfo* error = gcc_class(*r, "__gnu_cxx::__concurrence_lock_error");
  REQUIRE(error != nullptr);
  const program::AddressSpace* ram = copy.program->addresses().default_space();
  for (const analysis::ClassRole& role : error->roles) {
    if (role.function == program::Address{ram, 0x418ea0}) CHECK(role.role != "destructor");
  }
}

TEST_CASE("C++ Class Recovery retypes a custom-storage `this` typed by a stored pointer, keeping its source") {
  // MinGW's DWARF parameters have custom storage; `this` is a stored pointer to DWARF's class.
  // Java's instanceof Pointer covers it, and ParameterDB.setDataType keeps the parameter's source.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-w64-mingw32-657bb7c3", "/O0g/cpp_classes.exe", true);
  if (!r) return;
  const program::AddressSpace* ram = copy.program->addresses().default_space();
  const auto f = copy.model->functions().entries().find(program::Address{ram, 0x140013fb0});
  REQUIRE(f != copy.model->functions().entries().end());
  const std::vector<program::Variable> params = copy.model->functions().parameters(*f->second);
  REQUIRE_FALSE(params.empty());
  CHECK(program::var_type_path(copy.model->types(), copy.model->functions().data_type(params[0])) == "/ClassDataTypes/Rect/Rect *");
  CHECK(copy.model->symbols().source_name(params[0].source) == "USER_DEFINED");
}

TEST_CASE("C++ Class Recovery on a g++ program with DWARF uses DWARF's classes in place") {
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-a1d19e67", "/O0g/cpp_classes");
  if (!r) return;
  // Java makes a second structure beside DWARF's: in its folder, where DWARF's constructor's
  // function definition already has the name (Circle.conflict), with its members as Circle_data.
  const analysis::ClassInfo* circle = gcc_class(*r, "Circle");
  REQUIRE(circle != nullptr);
  CHECK(circle->structure == "/DWARF/classes.cpp/Circle");
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  CHECK(types->listed_named("/DWARF/classes.cpp/Circle/Circle.conflict") == nullptr);
  CHECK(types->listed_named("/DWARF/classes.cpp/Circle/Circle_data") == nullptr);
  CHECK(types->listed_named("/ClassDataTypes/Circle/Circle") == nullptr);
  CHECK(types->listed_named("/DWARF/classes.cpp/Circle/Circle_vftable") != nullptr);
}

TEST_CASE("C++ Class Recovery on an older non-PIE g++ program: .rodata mapped with its code's permissions holds the typeinfos") {
  // Ghidra's own Linux sleigh: .rodata shares the code's r-x segment, and Java skips every
  // typeinfo in executable memory (0 classes, where there are 108).
  Copy copy;
  const auto r = recover_gcc_classes(copy, "hostelf-ghidra-ae4fe15c", "/decompiler/sleigh");
  if (!r) return;
  CHECK(r->size() == 108);
  const program::AddressSpace* ram = copy.program->addresses().default_space();
  const auto& data = copy.model->defined_data();
  const auto it = data.find(program::Address{ram, 0x4830f8});  // a typeinfo in .rodata
  REQUIRE(it != data.end());
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  CHECK(types->path(it->second.type).ends_with("ClassTypeInfoStructure"));
}

TEST_CASE("C++ Class Recovery keeps a vftable's null slots and numbers them; a deleted virtual's slot is the class's deleted one") {
  // MinGW at -O0: abstract Animal's vtable is [0, 0, legs, __cxa_pure_virtual, self] (its
  // destructors' slots null). Java dropped the nulls, laid a 3-member structure over the first
  // three slots and named the pure slot after a child's slot #2 (~Cage). Sealed's slot holding
  // __cxa_deleted_virtual was taken for one of Sealed's own functions.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-w64-mingw32-bdaef1cd", "/O0g/cpp_itanium.exe");
  if (!r) return;
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const program::DataTypeRecord* animal = types->listed_named("/ClassDataTypes/zoo/Animal/Animal_vftable");
  REQUIRE(animal != nullptr);
  CHECK(types->length(animal->id) == 40);
  const auto member = [&](const program::DataTypeRecord& t, int offset) -> const program::TypeComponent* {
    for (const program::TypeComponent& c : t.components) {
      if (c.offset == offset) return &c;
    }
    return nullptr;
  };
  const program::TypeComponent* legs = member(*animal, 16);
  REQUIRE(legs != nullptr);
  CHECK(legs->name == std::optional<std::string>("legs"));
  CHECK(legs->comment == std::optional<std::string>("Animal virtual function #3"));
  const program::TypeComponent* sound = member(*animal, 24);
  REQUIRE(sound != nullptr);
  CHECK(sound->name == std::optional<std::string>("sound"));
  CHECK(sound->comment == std::optional<std::string>("Animal pure virtual function #4"));  // no leading space
  const program::DataTypeRecord* sealed = types->listed_named("/ClassDataTypes/zoo/Sealed/Sealed_vftable");
  REQUIRE(sealed != nullptr);
  const program::TypeComponent* gone = member(*sealed, 24);
  REQUIRE(gone != nullptr);
  CHECK(gone->name == std::optional<std::string>("vfunction4"));
  CHECK(gone->comment.value_or("").ends_with("Sealed deleted virtual function #4"));
}

TEST_CASE("C++ Class Recovery finds the pure virtual function past an abstract class's null slots") {
  // Ghidra's own Linux decompile: identifyPureVirtualFunction passes over a class's leading null
  // slots (its sameFunction stays null), so the abstract classes' __cxa_pure_virtual is found and
  // fixupPurecallFunctionDefs gives each pure slot its child's signature at the end of the run.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "hostelf-ghidra-ae4fe15c", "/decompiler/decompile");
  if (!r) return;
  CHECK(r->size() == 646);
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const program::DataTypeRecord* clone = types->listed_named("/ClassDataTypes/ghidra/Action/clone");
  REQUIRE(clone != nullptr);
  const program::DataTypeRecord* returns = types->find(types->typedef_base(clone->target));
  CHECK((returns != nullptr && returns->kind == program::TypeKind::Pointer));
}

TEST_CASE("C++ Class Recovery keeps a typeinfo that starts where a special one ends") {
  // i686 MinGW: Bat's typeinfo follows __vmi_class_type_info's at once; Java's address set of the
  // special typeinfos goes one past each, so Bat's was taken for part of it and Bat lost.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-i686-w64-mingw32-17f8d32c", "/O2s/cpp_itanium.exe");
  if (!r) return;
  CHECK(gcc_class(*r, "zoo::Bat") != nullptr);
}

namespace {

/// A structure's components by offset: their names and their types' paths.
std::map<int, std::pair<std::string, std::string>> components_of(const program::DataTypeManager& types, std::string_view path) {
  std::map<int, std::pair<std::string, std::string>> out;
  const program::DataTypeRecord* t = types.listed_named(path);
  if (t == nullptr) return out;
  for (const program::TypeComponent& c : t->components) out[c.offset] = {c.name.value_or(""), types.path(c.type)};
  return out;
}

}  // namespace

TEST_CASE("C++ Class Recovery lays out g++'s virtual inheritance: each vftable by its subobject, a complete-object structure") {
  // g++ -fdump-lang-class: Bat (48 bytes) has Mammal at 0, Winged at 16 and the virtual Animal at
  // 32, a vptr in each; Mammal Animal at 16; Tagged Animal (its primary base) at 0, Tag at 12.
  // Java pairs direct bases with vftables by position and gives up on all four.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-01e6cb43", "/O2s/cpp_itanium");
  if (!r) return;
  const analysis::ClassInfo* bat = gcc_class(*r, "zoo::Bat");
  REQUIRE(bat != nullptr);
  CHECK(bat->vftables.size() == 3);
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const auto b = components_of(*types, "/ClassDataTypes/zoo/Bat/Bat");
  REQUIRE(b.contains(0));
  REQUIRE(b.contains(16));
  REQUIRE(b.contains(32));
  CHECK(b.at(0).second == "/ClassDataTypes/zoo/Bat/Bat_vftable_for_Mammal *");
  CHECK(b.at(16).second == "/ClassDataTypes/zoo/Bat/Bat_vftable_for_Winged *");
  CHECK(b.at(32).second == "/ClassDataTypes/zoo/Bat/Bat_vftable_for_Animal *");
  const auto m = components_of(*types, "/ClassDataTypes/zoo/Mammal/Mammal");
  REQUIRE(m.contains(0));
  REQUIRE(m.contains(16));
  CHECK(m.at(0).second == "/ClassDataTypes/zoo/Mammal/Mammal_vftable *");
  CHECK(m.at(16).second == "/ClassDataTypes/zoo/Mammal/Mammal_vftable_for_Animal *");
  const auto t = components_of(*types, "/ClassDataTypes/zoo/Tagged/Tagged");
  REQUIRE(t.contains(0));
  REQUIRE(t.contains(12));
  CHECK(t.at(0).second == "/ClassDataTypes/zoo/Tagged/Tagged_vftable *");
  CHECK(t.at(12).first == "Tag");
}

TEST_CASE("C++ Class Recovery lays out a 32-bit program's virtual bases where their signed vbase offsets put them") {
  // i686: Mammal's Animal at 8, Bat's Winged at 8 and Animal at 16. The typeinfo's 32-bit offset
  // is masked as Java masks it, its sign taken back.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-i686-linux-gnu-434658cf", "/O2s/cpp_itanium");
  if (!r) return;
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const auto m = components_of(*types, "/ClassDataTypes/zoo/Mammal/Mammal");
  REQUIRE(m.contains(8));
  CHECK(m.at(8).second == "/ClassDataTypes/zoo/Mammal/Mammal_vftable_for_Animal *");
  const auto b = components_of(*types, "/ClassDataTypes/zoo/Bat/Bat");
  REQUIRE(b.contains(8));
  REQUIRE(b.contains(16));
  CHECK(b.at(8).second == "/ClassDataTypes/zoo/Bat/Bat_vftable_for_Winged *");
  CHECK(b.at(16).second == "/ClassDataTypes/zoo/Bat/Bat_vftable_for_Animal *");
}

TEST_CASE("C++ Class Recovery with virtual inheritance's layout off does as Ghidra's script: no vftables, no structure") {
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-01e6cb43", "/O2s/cpp_itanium", false, false);
  if (!r) return;
  const analysis::ClassInfo* bat = gcc_class(*r, "zoo::Bat");
  REQUIRE(bat != nullptr);
  CHECK(bat->vftables.empty());
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  CHECK(types->listed_named("/ClassDataTypes/zoo/Bat/Bat") == nullptr);
}

TEST_CASE("C++ Class Recovery records the Itanium constructor and destructor variants a function's mangled names give") {
  // Names stay Ghidra's; the variant goes in the role's record and reason: Mammal's base-object
  // constructor (C2) and complete-object one (C1) apart, Cage<int>'s one function both, Bat's
  // virtual thunk to its complete-object destructor.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-01e6cb43", "/O0g/cpp_itanium");
  if (!r) return;
  const auto variants = [&](std::string_view path, std::string_view role) {
    std::set<std::string> out;
    if (const analysis::ClassInfo* c = gcc_class(*r, path)) {
      for (const analysis::ClassRole& x : c->roles) {
        if (x.role == role) out.insert(x.variant);
      }
    }
    return out;
  };
  CHECK(variants("zoo::Mammal", "constructor") == std::set<std::string>{"C1", "C2"});
  CHECK(variants("zoo::Cage<int>", "constructor") == std::set<std::string>{"C1 C2"});
  CHECK(variants("zoo::Bat", "destructor").contains("Tv:D1"));
  const analysis::ClassInfo* mammal = gcc_class(*r, "zoo::Mammal");
  REQUIRE(mammal != nullptr);
  bool said = false;
  for (const analysis::ClassRole& x : mammal->roles) {
    if (x.variant == "C2") said = x.reason.find("base-object constructor (C2)") != std::string::npos;
  }
  CHECK(said);
}

TEST_CASE("C++ Class Recovery keeps a class whose base is a library's, the base with a stand-in structure") {
  // ZooError : std::runtime_error, whose typeinfo is libstdc++'s (an import, in the EXTERNAL
  // block). Java can't read the base and leaves ZooError out; Geryon keeps both, runtime_error
  // with a stand-in: its vftable pointer, and its size to ZooError's code_ at 16 (AArch64).
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-aarch64-linux-gnu-2248f8c8", "/O2s/cpp_itanium");
  if (!r) return;
  const analysis::ClassInfo* error = gcc_class(*r, "zoo::ZooError");
  const analysis::ClassInfo* base = gcc_class(*r, "std::runtime_error");
  REQUIRE(error != nullptr);
  REQUIRE(base != nullptr);
  CHECK(error->parents == std::vector<std::int64_t>{base->ns});
  REQUIRE(error->vftables.size() == 1);
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const program::DataTypeRecord* stand_in = types->listed_named("/ClassDataTypes/std/runtime_error/runtime_error");
  REQUIRE(stand_in != nullptr);
  CHECK(types->length(stand_in->id) == 16);
  const auto c = components_of(*types, "/ClassDataTypes/std/runtime_error/runtime_error");
  REQUIRE(c.contains(0));
  CHECK(c.at(0).first == "vftablePtr");
}

TEST_CASE("C++ Class Recovery with library bases off leaves such a class out, as Ghidra's script") {
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-aarch64-linux-gnu-2248f8c8", "/O2s/cpp_itanium", false, false);
  if (!r) return;
  CHECK(gcc_class(*r, "zoo::ZooError") == nullptr);
  CHECK(gcc_class(*r, "std::runtime_error") == nullptr);
}

TEST_CASE("C++ Class Recovery on MinGW against libstdc++-6.dll: an auto-import fixup's label isn't a typeinfo's name") {
  // ld labels the fields it patches at load (__fu<n>_<import>): here each typeinfo's vptr, so the
  // label is the typeinfo's primary symbol. Java takes it for the typeinfo's name and keeps none
  // of them (0 classes); like a .rdata$ section label, it's passed over for the typeinfo's string.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "itanium-x86_64-w64-mingw32-c45a7835", "/O2g-dll/cpp_itanium.exe", false, false);
  if (!r) return;
  CHECK(r->size() == 12);
  CHECK(gcc_class(*r, "zoo::Bat") != nullptr);
}

TEST_CASE("C++ Class Recovery types a DWARF class's vptr, never the base class subobject over it") {
  // Circle : Shape with DWARF: Circle's member at the vftable's offset is super_Shape, a structure;
  // Shape's is _vptr.Shape. Under the permissive policy the vptr is typed with Shape's vftable, but
  // the base subobject stays whole (it was replaced by Circle's vftable pointer).
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-a1d19e67", "/O0g/cpp_classes", true);
  if (!r) return;
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const auto circle = components_of(*types, "/DWARF/classes.cpp/Circle");
  REQUIRE(circle.contains(0));
  CHECK(circle.at(0).first == "super_Shape");
  CHECK(circle.at(0).second == "/DWARF/classes.cpp/Shape");
  const auto shape = components_of(*types, "/DWARF/classes.cpp/Shape");
  REQUIRE(shape.contains(0));
  CHECK(shape.at(0).first == "_vptr.Shape");
  CHECK(shape.at(0).second == "/DWARF/classes.cpp/Shape/Shape_vftable *");
}

TEST_CASE("C++ Class Recovery lays a DWARF class with a virtual base out beside DWARF's, which stays as imported") {
  // Ghidra's DWARF has Bat as super_Mammal (16 bytes) and all 32 of Winged at 16, the shared
  // Animal nowhere. The user's choice: Geryon's complete object beside it is the class's structure;
  // DWARF's is left as it was imported. Tagged, without a virtual base, keeps DWARF's in place.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-01e6cb43", "/O2g/cpp_itanium");
  if (!r) return;
  const analysis::ClassInfo* bat = gcc_class(*r, "zoo::Bat");
  const analysis::ClassInfo* tagged = gcc_class(*r, "zoo::Tagged");
  REQUIRE(bat != nullptr);
  REQUIRE(tagged != nullptr);
  CHECK(bat->structure == "/ClassDataTypes/zoo/Bat/Bat");
  CHECK(tagged->structure == "/DWARF/itanium.cpp/zoo/Tagged");
  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  const auto ours = components_of(*types, "/ClassDataTypes/zoo/Bat/Bat");
  REQUIRE(ours.contains(32));
  CHECK(ours.at(32).second == "/ClassDataTypes/zoo/Bat/Bat_vftable_for_Animal *");
  const auto dwarf = components_of(*types, "/DWARF/itanium.cpp/zoo/Bat");
  REQUIRE(dwarf.contains(16));
  CHECK(dwarf.at(16).first == "super_Winged");
  CHECK(dwarf.at(16).second == "/DWARF/itanium.cpp/zoo/Winged");
  const auto mammal = components_of(*types, "/DWARF/itanium.cpp/zoo/Mammal");
  REQUIRE(mammal.contains(0));
  CHECK(mammal.at(0).second == "/DWARF/_UNCATEGORIZED_/_func_int_varargs * *");  // untouched
}

TEST_CASE("the C++ header declares each virtual method once: a later vftable's thunk to it is said in its comment") {
  // g++ -O0: Bat's Winged-in-Bat and Animal-in-Bat vftables hold this-adjusting thunks (sub rdi;
  // jmp, its jmp a tail call) to the methods its first one holds.
  Copy copy;
  const auto r = recover_gcc_classes(copy, "programs-x86_64-linux-gnu-01e6cb43", "/O0g/cpp_itanium");
  if (!r) return;
  auto header = analysis::class_header(*copy.editor, *copy.model, {}, {});
  REQUIRE(header);
  const std::size_t bat = header->find("class Bat : public ::classes::zoo::Mammal, public ::classes::zoo::Winged {");
  REQUIRE(bat != std::string::npos);
  const std::string body = header->substr(bat, header->find("};", bat) - bat);
  CHECK(body.find("virtual char *sound();") != std::string::npos);
  CHECK(body.find("for Winged 1 (thunk)") != std::string::npos);
  CHECK(body.find("sound_2") == std::string::npos);
  CHECK(body.find("span_2") == std::string::npos);
}

TEST_CASE("a copy of a data type manager is its own: its records, lookups and lists, the original gone") {
  // Its records stay put as types come, pointed at by its order and ids, and its lists point at
  // them too: a copy's must be its own.
  Copy copy;
  if (!copy.open()) return;
  std::optional<program::DataTypeManager> copied;
  std::string path;
  std::int64_t id = 0;
  {
    auto types = program::DataTypeManager::load(*copy.program);
    REQUIRE(types);
    REQUIRE_FALSE(types->listed().empty());
    const program::DataTypeRecord* first = types->listed().front();
    id = first->id;
    path = types->path(id);
    REQUIRE(types->listed_named(path) != nullptr);
    copied.emplace(*types);
  }
  const program::DataTypeRecord* found = copied->find(id);
  REQUIRE(found != nullptr);
  CHECK(copied->path(id) == path);
  CHECK(copied->listed_named(path) == found);
  CHECK(copied->listed().front() == found);
  CHECK(std::ranges::distance(copied->all()) > 0);
  CHECK(&*copied->all().begin() != nullptr);
}

TEST_CASE("C++ Class Recovery's classes and roles are kept as records the Classes view reads back; a run takes one hierarchy, or none twice") {
  const auto find_class = [](const std::vector<analysis::ClassInfo>& classes, std::string_view path) -> const analysis::ClassInfo* {
    const auto it = std::ranges::find(classes, path, &analysis::ClassInfo::path);
    return it == classes.end() ? nullptr : &*it;
  };
  // The C++ header export compiles, for the program's architecture, where there's that
  // compiler.
  const auto compiles = [](const std::filesystem::path& dir, const std::string& header) {
    const std::string cxx = "i686-linux-gnu-g++";
    if (std::system((cxx + " --version > /dev/null 2>&1").c_str()) != 0) {
      MESSAGE("no i686-linux-gnu-g++: the header isn't compiled");
      return;
    }
    const std::filesystem::path file = dir / "classes.hpp";
    std::ofstream(file) << header;
    const std::string compile = cxx + " -std=c++17 -fsyntax-only -Wall -Wextra -Werror -x c++ '" + file.string() + "' 2>&1";
    CHECK_MESSAGE(std::system(compile.c_str()) == 0, header);
  };
  {
    // Without a PDB, the roles come from the recovery's steps, each with its reason.
    Copy copy;
    if (!copy.open("hostpe-ghidra-38f53605", "/hostpe-ghidra-38f53605/class-winhellocpp/WinHelloCPP.exe")) return;
    analysis::Manager manager(*copy.editor, *copy.model, test::real_ghidra()->root);
    for (auto& analyzer : analysis::native_analyzers()) manager.add(std::move(analyzer));
    auto result = analysis::recover_classes(manager, {});
    REQUIRE(result);
    CHECK(result->classes.size() == 4);
    const analysis::ClassInfo* exception = find_class(result->classes, "std::exception");
    REQUIRE(exception != nullptr);
    CHECK(exception->descriptor.has_value());
    CHECK(exception->structure == "/ClassDataTypes/std/exception/exception");
    REQUIRE(exception->vftables.size() == 1);
    CHECK(exception->vftables.front().structure == "/ClassDataTypes/std/exception/exception_vftable");
    CHECK_FALSE(exception->vftables.front().slots.empty());
    CHECK(std::ranges::count(exception->roles, std::string("constructor"), &analysis::ClassRole::role) == 3);
    for (const analysis::ClassRole& r : exception->roles) {
      CHECK_FALSE(r.step.empty());
      CHECK_FALSE(r.reason.empty());
      // A constructor writes the class's vftable: the first of what its reason speaks of.
      if (r.role == "constructor") {
        REQUIRE_FALSE(r.links.empty());
        CHECK(r.links.front() == exception->vftables.front().address);
      }
    }
    const analysis::ClassInfo* bad_alloc = find_class(result->classes, "std::bad_alloc");
    REQUIRE(bad_alloc != nullptr);
    CHECK(bad_alloc->parents == std::vector<std::int64_t>{exception->ns});
    CHECK(bad_alloc->single_inheritance);
    // The view's reading of the program: the same classes, roles and vftables.
    const std::vector<analysis::ClassInfo> stored = analysis::stored_classes(*copy.model);
    REQUIRE(stored.size() == result->classes.size());
    for (const analysis::ClassInfo& c : result->classes) {
      const analysis::ClassInfo* kept = find_class(stored, c.path);
      REQUIRE_MESSAGE(kept != nullptr, c.path);
      CHECK(kept->parents == c.parents);
      CHECK(kept->structure == c.structure);
      CHECK(kept->roles.size() == c.roles.size());
      REQUIRE(kept->vftables.size() == c.vftables.size());
      for (std::size_t i = 0; i < c.vftables.size(); ++i) CHECK(kept->vftables[i].slots == c.vftables[i].slots);
    }
    CHECK(analysis::role_title("deleting_destructor") == "Deleting destructor");
    // As C++: the classes in their namespaces, bad_alloc a std::exception with a virtual destructor.
    auto header = analysis::class_header(*copy.editor, *copy.model, {}, {});
    REQUIRE(header);
    CHECK(header->find("namespace classes {") != std::string::npos);
    CHECK(header->find("class bad_alloc : public ::classes::std::exception {") != std::string::npos);
    CHECK(header->find("virtual ~exception();") != std::string::npos);
    CHECK(header->find("exception(") != std::string::npos);
    compiles(copy.dir.path(), *header);
    // Run again: every class is recovered already, so none is taken.
    auto again = analysis::recover_classes(manager, {});
    REQUIRE(again);
    CHECK(again->classes.empty());
  }
  {
    // With a PDB, its structures; and one class's hierarchy: its relatives, not the program's
    // other classes.
    Copy copy;
    REQUIRE(copy.open("pe-pdb-i686-pc-windows-msvc-2b71532f", "/O2g/pe_pdb_cpp.exe"));
    analysis::Manager manager(*copy.editor, *copy.model, test::real_ghidra()->root);
    for (auto& analyzer : analysis::native_analyzers()) manager.add(std::move(analyzer));
    const program::SymbolTable& table = copy.model->symbols();
    std::int64_t circle_ns = 0;
    for (const program::Symbol& s : table.all()) {
      if (s.type == table.class_type && table.path(s) == "geometry::Circle") circle_ns = s.id;
    }
    REQUIRE(circle_ns != 0);
    analysis::ClassRecoveryOptions options;
    options.scope = analysis::ClassScope::Hierarchy;
    options.hierarchy_of = circle_ns;
    auto result = analysis::recover_classes(manager, options);
    REQUIRE(result);
    // Circle's: Shape, Square, Badge (Circle's child) and Named (Badge's other parent); not the
    // diamond (Base, Left, Right, Diamond).
    CHECK(result->classes.size() == 5);
    for (const char* name : {"geometry::Circle", "geometry::Shape", "geometry::Square", "geometry::Badge", "geometry::Named"}) {
      CHECK_MESSAGE(find_class(result->classes, name) != nullptr, name);
    }
    CHECK(find_class(result->classes, "geometry::Diamond") == nullptr);
    const analysis::ClassInfo* circle = find_class(result->classes, "geometry::Circle");
    REQUIRE(circle != nullptr);
    CHECK(circle->structure == "/pe_pdb_cpp.pdb/geometry/Circle");
    REQUIRE_FALSE(circle->vftables.empty());
    CHECK(circle->vftables.front().structure == "/pe_pdb_cpp.pdb/geometry/Circle/Circle_vftable");
    CHECK(analysis::stored_classes(*copy.model).size() == 5);
    // As C++, the PDB's structures as the classes: Badge's two bases.
    auto header = analysis::class_header(*copy.editor, *copy.model, {}, {});
    REQUIRE(header);
    CHECK(header->find("class Badge : public ::classes::geometry::Circle, public ::classes::geometry::Named {") != std::string::npos);
    compiles(copy.dir.path(), *header);
    // That class again: it's recovered already.
    auto again = analysis::recover_classes(manager, options);
    CHECK_FALSE(again);
  }
}

TEST_CASE("a block zero-extended keeps one fragment, and a type resolves before its data") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // ElfProgramBuilder.expandProgramHeaderBlocks: a block, its .expand, joined, then their fragments.
  for (const auto& [name, at] : {std::pair{"tail", "ram:70000000"}, std::pair{"tail.expand", "ram:70000010"}}) {
    REQUIRE(applier.apply(item("block_create", {{"name", text(name)}, {"address", text(at)}, {"length", Value::integer(16)}, {"fill", Value::integer(0)}})));
  }
  REQUIRE(applier.apply(item("block_join", {{"name", text("tail")}, {"other", text("tail.expand")}})));
  auto joined = applier.apply(item("fragment_join", {{"address", text("ram:7000000f")}, {"other", text("ram:70000010")}}));
  REQUIRE_MESSAGE(joined, (joined ? "" : joined.error().to_string()));
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"fragment"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::string text_out;
  for (int c; (c = std::fgetc(out)) != EOF;) text_out += static_cast<char>(c);
  std::fclose(out);
  CHECK(text_out.find("\"path\":\"/tail\",\"ranges\":[[\"ram:70000000\",\"ram:7000001f\"]]") != std::string::npos);
  CHECK(text_out.find("tail.expand") == std::string::npos);

  // DataTypeManager.resolve of an array: its path, made whether or not data follows.
  auto resolved = applier.apply(item("type_resolve", {{"type", text("dword[3]")}}));
  REQUIRE_MESSAGE(resolved, (resolved ? "" : resolved.error().to_string()));
  REQUIRE(resolved->as_text() != nullptr);
  CHECK(*resolved->as_text() == "/dword[3]");
  // Dimensions read as C's, so a nested array's name parses back to itself.
  auto nested = applier.apply(item("type_resolve", {{"type", text("byte[9][32]")}}));
  REQUIRE_MESSAGE(nested, (nested ? "" : nested.error().to_string()));
  REQUIRE(nested->as_text() != nullptr);
  CHECK(*nested->as_text() == "/byte[9][32]");
}

TEST_CASE("a stack variable made among the parameters takes its offset by force, removing a parameter it overlaps (FunctionStackFrame.createVariable)") {
  // edit-check found it (i686, seed 7): a 4-byte stack variable made at 0x10 inside an int[4]
  // parameter at 0x4. Ghidra inserts it as a parameter, sets custom storage, then puts it at 0x10
  // with setDataType(type, storage, force), whose checkVariableConflict removes the array.
  Copy copy;
  if (!copy.open("programs-i686-linux-gnu-2ae77746", "/programs-i686-linux-gnu-2ae77746/O2g/function_pointers")) return;
  const program::Address entry = *copy.program->addresses().parse("ram:00011020");
  REQUIRE(copy.model->function_at(entry) != nullptr);
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  auto updated = applier.apply(item("function_update", {{"entry", text(entry.str())},
                                                       {"params", Value::list({Value::object({{"name", text("a")}, {"type", text("int[4]")}}),
                                                                               Value::object({{"name", text("b")}, {"type", text("void *")}})})}}));
  REQUIRE_MESSAGE(updated, (updated ? "" : updated.error().to_string()));
  auto made = applier.apply(item("stack_variable", {{"entry", text(entry.str())}, {"name", text("s")}, {"offset", Value::integer(16)}, {"type", text("undefined4")}}));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"function"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::string record;
  for (std::string line; ;) {
    const int c = std::fgetc(out);
    if (c == EOF || c == '\n') {
      if (line.find("\"entry\":\"ram:11020\"") != std::string::npos) record = line;
      line.clear();
      if (c == EOF) break;
      continue;
    }
    line += static_cast<char>(c);
  }
  std::fclose(out);
  INFO(record);
  CHECK(record.find(R"("params":[{"ordinal":0,"name":"s","type":"/undefined4","storage":"Stack[0x10]:4")") != std::string::npos);
  CHECK(record.find(R"({"ordinal":1,"name":"b","type":"/void *","storage":"Stack[0x18]:4")") != std::string::npos);
  CHECK(record.find(R"("name":"a")") == std::string::npos);
  CHECK(record.find(R"("custom_storage":true)") != std::string::npos);
}

TEST_CASE("the model follows a type change to what's laid out from it: other data of a structure, and parameters' dynamic storage") {
  // edit-check found both (x86-64 MinGW addto.dll): after a 32-bit archive's types replaced
  // ULONG_PTR, VirtualProtect's SIZE_T dwSize was 4 bytes as stored and 8 in the model; and a
  // structure grown by an edit kept its old length in the model at every other instance.
  const std::string project = "addto-x86_64-w64-mingw32-d459e621", path = "/addto-x86_64-w64-mingw32-d459e621/O1g/addto.dll";
  Copy copy;
  if (!copy.open(project, path)) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // What the model says against what a model opened now reads.
  const auto fresh = [&]() {
    auto opened = listing::ListingModel::open(*copy.program, listing::ListingModel::default_config(*copy.program));
    REQUIRE(opened);
    return std::move(*opened);
  };
  SUBCASE("a structure lengthened is longer at each of its instances") {
    std::map<std::int64_t, int> uses;
    for (const auto& [a, d] : copy.model->defined_data()) {
      if (program::type_kind(d.type) == program::TypeKind::Composite) ++uses[d.type];
    }
    const auto most = std::ranges::max_element(uses, {}, [](const auto& u) { return u.second; });
    REQUIRE(most != uses.end());
    REQUIRE(most->second >= 2);
    const std::int64_t type = most->first;
    const int length = copy.model->types().length(type);
    auto r = applier.apply(item("type_length", {{"type", text(copy.model->types().path(type))}, {"length", Value::integer(length + 4)}}));
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
    auto now = fresh();
    int checked = 0;
    for (const auto& [a, d] : copy.model->defined_data()) {
      if (d.type != type) continue;
      const program::DefinedData* read = now->defined_data_containing(a);
      REQUIRE(read != nullptr);
      INFO(a.str());
      CHECK(d.length == read->length);
      ++checked;
    }
    CHECK(checked == most->second);
  }
  SUBCASE("a typedef's base replaced by a smaller one shrinks the dynamic storage of a parameter of it") {
    const std::filesystem::path archive = test::real_ghidra()->root / "Ghidra/Features/Base/data/typeinfo/win32/windows_vs12_32.gdt";
    REQUIRE(std::filesystem::exists(archive));
    auto r = applier.apply(item("type_from_archive", {{"archive", text(archive.string())}, {"type", text("/UIAutomationClient.h/functions/_func_15076")}, {"handler", text("replace")}}));
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
    auto now = fresh();
    int checked = 0;
    for (const program::Function& f : copy.model->functions().all()) {
      if (f.custom_storage()) continue;
      const program::Function* read = now->function_at(f.entry);
      REQUIRE(read != nullptr);
      REQUIRE(read->params.size() == f.params.size());
      for (std::size_t i = 0; i < f.params.size(); ++i) {
        INFO(f.entry.str() << " " << f.params[i].name);
        CHECK(program::serialize_storage(f.params[i].storage) == program::serialize_storage(read->params[i].storage));
        ++checked;
      }
    }
    CHECK(checked > 0);
  }
}

TEST_CASE("a DataTypeCleaner cleans each type it's given as itself, though the last one is gone and another took its place") {
  // apply-check found it (BPF bpf_helpers.o): a skeleton signature's parameters, each a pointer made
  // afresh and freed once cleaned, came out as the first's (long double * stream for __pformat_t *):
  // the cleaner knew its copies by the address of what it copied, and the next pointer took it.
  Copy copy;
  if (!copy.open()) return;
  const edit::CaptureSource source{copy.program->profile(), copy.model->symbols(), copy.model->functions(), copy.model->types()};
  std::map<std::int64_t, edit::DataTypePtr> made;
  edit::Editor::Cleaner cleaner(*copy.editor);
  std::vector<std::string> cleaned;
  for (const char* path : {"/int *", "/char *", "/short *", "/int *"}) {
    auto type = edit::path_type(source, path, made);
    REQUIRE(type);
    REQUIRE(*type != nullptr);
    auto clean = cleaner.clean(*type);
    REQUIRE(clean);
    REQUIRE(*clean != nullptr);
    REQUIRE((*clean)->kind == edit::DataType::Kind::Pointer);
    REQUIRE((*clean)->target != nullptr);
    cleaned.push_back((*clean)->target->name);
  }  // each type made here is gone before the next is made
  edit::release_archive_types(made);
  CHECK(cleaned == std::vector<std::string>{"int", "char", "short", "int"});
}

TEST_CASE("a parameter given another program's undefined4 leaves the signature source the commit's, the type being new to this one") {
  // apply-check found it (mingw both/control_flow.exe): resolving undefined4 from the other program
  // made its record in the same step, and the check for an undefined type (Undefined.isUndefined)
  // read the program's view, which didn't have it yet, so the signature became IMPORTED.
  const std::string project = "gope-x86_64-w64-mingw32-ea5814d9", path = "/gope-x86_64-w64-mingw32-ea5814d9/both/control_flow.exe";
  Copy copy, other;
  if (!copy.open(project, path) || !other.open(project, path)) return;
  const program::Address entry = *copy.program->addresses().parse("ram:140002910");
  REQUIRE(copy.model->function_at(entry) != nullptr);
  REQUIRE(copy.model->functions().signature_source(*copy.model->function_at(entry)) == copy.editor->default_source());
  const auto& install = test::real_ghidra();
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install, tool).path.value_or(std::filesystem::path());
  }
  REQUIRE_FALSE(binary.empty());
  decomp::DecompilerPool::Options pool_options;
  pool_options.binary = binary;
  pool_options.processes = 1;
  auto pool = decomp::DecompilerPool::open(*copy.model, pool_options);
  REQUIRE(pool);
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  target.decompile = [&](program::Address at) -> Result<decomp::DecodedFunction> {
    const program::Function* f = copy.model->function_at(at);
    if (f == nullptr) return fail(Errc::NotFound, "no function at " + at.str());
    std::optional<Result<decomp::Decompiled>> done;
    (*pool)->submit(*f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> r) { done = std::move(r); });
    (*pool)->wait();
    if (!done || !*done) return fail(Errc::Internal, "the decompile failed");
    if ((*done)->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, (*done)->error);
    return decomp::decode_function(decomp::Ids(copy.program->profile()), copy.program->addresses(), (*done)->output);
  };
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.program_sources = [&](const std::string& name) -> listing::ListingModel* { return name == "other" ? other.model.get() : nullptr; };
  Applier applier(target, options);
  Item typed = item("high_apply", {{"entry", text(entry.str())}, {"name", text("param_3")}, {"type", text("/undefined4")}, {"from", text("other")}, {"skeleton", Value::boolean(true)}});
  typed.source = Source::Imported;
  auto r = applier.apply(typed);
  REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
  // The commit's ANALYSIS; an undefined type raises it no further (updateSignatureSourceAfterVariableChange).
  CHECK(copy.model->functions().signature_source(*copy.model->function_at(entry)) == copy.editor->analysis_source());
}

TEST_CASE("a local renamed as a default parameter is named by default again, as validateNameSource's first test has it") {
  // apply-check found it (mingw control_flow.exe): a local renamed param_2 is DEFAULT in Ghidra,
  // and one renamed param_1 doesn't meet the parameter of that name.
  Copy copy;
  if (!copy.open("programs-i686-linux-gnu-2ae77746", "/programs-i686-linux-gnu-2ae77746/O2g/function_pointers")) return;
  const program::Address entry = *copy.program->addresses().parse("ram:00011020");
  REQUIRE(copy.model->function_at(entry) != nullptr);
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  auto local = [&]() -> const program::Variable* {
    for (const program::Variable& v : copy.model->function_at(entry)->locals) {
      if (program::serialize_storage(v.storage) == "Stack[-0x8]:4") return &v;
    }
    return nullptr;
  };
  auto made = applier.apply(item("stack_variable", {{"entry", text(entry.str())}, {"offset", Value::integer(-8)}, {"type", text("undefined4")}}));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  REQUIRE(local() != nullptr);
  const std::string default_name = local()->name;
  auto named = applier.apply(item("variable_rename", {{"entry", text(entry.str())}, {"name", text(default_name)}, {"new_name", text("kept")}}));
  REQUIRE_MESSAGE(named, (named ? "" : named.error().to_string()));
  REQUIRE(local() != nullptr);
  CHECK(local()->name == "kept");
  CHECK(local()->source != copy.editor->default_source());
  for (const char* as_param : {"param_2", "param_1"}) {
    auto back = applier.apply(item("variable_rename", {{"entry", text(entry.str())}, {"name", text(local()->name)}, {"new_name", text(as_param)}}));
    REQUIRE_MESSAGE(back, (back ? "" : back.error().to_string()));
    REQUIRE(local() != nullptr);
    CHECK(local()->name == default_name);
    CHECK(local()->source == copy.editor->default_source());
    auto again = applier.apply(item("variable_rename", {{"entry", text(entry.str())}, {"name", text(default_name)}, {"new_name", text("kept")}}));
    REQUIRE_MESSAGE(again, (again ? "" : again.error().to_string()));
  }
}

TEST_CASE("a decompiler variable split out of its merge group takes its storage's size, a join's pieces' and not its logical size (HighFunction.splitOutMergeGroup)") {
  // edit-check found it (i686, seed 7) once Geryon read a join's logical size: a double the x87
  // stack holds is a join of ST0:10 with logical size 8, and a variable split out there is
  // ST0:10, undefined1[10] in Ghidra (MappedEntry's size is its storage's), not MM0:8.
  Copy copy;
  if (!copy.open("programs-i686-linux-gnu-2ae77746", "/programs-i686-linux-gnu-2ae77746/O0g/floats")) return;
  const auto& install = test::real_ghidra();
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install, tool).path.value_or(std::filesystem::path());
  }
  REQUIRE_FALSE(binary.empty());
  decomp::DecompilerPool::Options pool_options;
  pool_options.binary = binary;
  pool_options.processes = 1;
  auto pool = decomp::DecompilerPool::open(*copy.model, pool_options);
  REQUIRE(pool);
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  target.decompile = [&](program::Address entry) -> Result<decomp::DecodedFunction> {
    const program::Function* f = copy.model->function_at(entry);
    if (f == nullptr) return fail(Errc::NotFound, "no function at " + entry.str());
    std::optional<Result<decomp::Decompiled>> done;
    (*pool)->submit(*f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> r) { done = std::move(r); });
    (*pool)->wait();
    if (!done || !*done) return fail(Errc::Internal, "the decompile failed");
    if ((*done)->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, (*done)->error);
    return decomp::decode_function(decomp::Ids(copy.program->profile()), copy.program->addresses(), (*done)->output);
  };
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  auto renamed = applier.apply(item("high_rename", {{"entry", text("ram:00011305")}, {"pick", Value::integer(2)}, {"new_name", text("split")}}));
  REQUIRE_MESSAGE(renamed, (renamed ? "" : renamed.error().to_string()));
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"function"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::string record;
  for (std::string line; ;) {
    const int c = std::fgetc(out);
    if (c == EOF || c == '\n') {
      if (line.find("\"entry\":\"ram:11305\"") != std::string::npos) record = line;
      line.clear();
      if (c == EOF) break;
      continue;
    }
    line += static_cast<char>(c);
  }
  std::fclose(out);
  INFO(record);
  CHECK(record.find(R"({"name":"split","type":"/undefined1[10]","storage":"ST0:10")") != std::string::npos);
  CHECK(record.find("MM0") == std::string::npos);
}

TEST_CASE("constant propagation runs a JVM invoke's computed payload: its stores to the parameter space are references") {
  // Ghidra's analyzed Shapes$Circle, where constant propagation is off by default: the invoke at
  // 0x1002e writes an argument to parameterSpace:4, which only the payload Jvm computes from the
  // class file shows.
  Copy copy;
  if (!copy.open("java-jvm-d5faf80e", "/java-jvm-d5faf80e/nog/Shapes$Circle.class")) return;
  const program::AddressSpace* ram = copy.program->addresses().find("ram");
  REQUIRE(ram != nullptr);
  const program::Address invoke{ram, 0x1002e};
  const auto to_parameters = [&]() {
    int n = 0;
    const auto& from = copy.model->references().from();
    if (const auto it = from.find(invoke); it != from.end()) {
      for (const program::Reference& r : it->second) n += r.to.space->name == "parameterSpace" ? 1 : 0;
    }
    return n;
  };
  REQUIRE(to_parameters() == 0);
  analysis::Manager manager(*copy.editor, *copy.model, test::real_ghidra()->root);
  for (auto& analyzer : analysis::native_analyzers()) manager.add(std::move(analyzer));
  const analysis::Analyzer* basic = manager.analyzer("Basic Constant Reference Analyzer");
  REQUIRE(basic != nullptr);
  manager.schedule_one_time(basic, copy.model->memory());
  analysis::Monitor monitor;
  REQUIRE(manager.run(monitor).has_value());
  CHECK(to_parameters() == 1);
}

TEST_CASE("analyzers Geryon leaves off are off only where the program stores nothing (analysis.default_off)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  analysis::Manager manager(*copy.editor, *copy.model, test::real_ghidra()->root);
  for (auto& analyzer : analysis::native_analyzers()) manager.add(std::move(analyzer));
  const analysis::Analyzer* known = manager.analyzer("Non-Returning Functions - Known");
  const analysis::Analyzer* discovered = manager.analyzer("Non-Returning Functions - Discovered");
  REQUIRE(known != nullptr);
  REQUIRE(discovered != nullptr);
  manager.read_options();
  CHECK(manager.enabled(*known));  // Ghidra's default
  CHECK(manager.enabled(*discovered));
  manager.set_default_off({"Non-Returning Functions - Known", "Non-Returning Functions - Discovered"});
  manager.read_options();
  CHECK_FALSE(manager.enabled(*known));
  CHECK_FALSE(manager.enabled(*discovered));
  // What a program stores wins: Geryon's default changes nothing that's written.
  auto stored = manager.step("Analysis Options", [&]() -> Result<void> { return copy.editor->set_option("Analyzers", "Non-Returning Functions - Known", 4, "true"); });
  REQUIRE_MESSAGE(stored, (stored ? "" : stored.error().to_string()));
  manager.read_options();
  CHECK(manager.enabled(*known));
  CHECK_FALSE(manager.enabled(*discovered));
}

TEST_CASE("an analysis whose first step writes nothing doesn't join the edit before it (pdb_apply_fuzz)") {
  Copy copy;
  if (!copy.open()) return;
  REQUIRE(copy.editor->step("Edit Option", [&]() -> Result<void> { return copy.editor->set_option("Program Information", "Fuzz Before", 0, "x"); }));
  const std::vector<std::string> before = copy.editor->undo_names();
  analysis::Manager manager(*copy.editor, *copy.model, test::real_ghidra()->root);
  REQUIRE(manager.step("Nothing", []() -> Result<void> { return {}; }));
  CHECK(copy.editor->undo_names() == before);
  REQUIRE(manager.step("Something", [&]() -> Result<void> { return copy.editor->set_option("Program Information", "Fuzz After", 0, "y"); }));
  // A step of undo of its own: undoing it leaves the edit before it.
  REQUIRE(copy.editor->undo_names().size() == before.size() + 1);
  CHECK(copy.editor->undo_names().front() == "Something");
  REQUIRE(copy.editor->undo());
  CHECK(copy.editor->undo_names() == before);
}

TEST_CASE("a range moves into a fragment of its own, and a pointer component leaves an undefined one") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // DataDirectory.createFragment: the range leaves the block's fragment for one of its own.
  REQUIRE(applier.apply(item("block_create", {{"name", text("rdata")}, {"address", text("ram:70000000")}, {"length", Value::integer(32)}, {"fill", Value::integer(0)}})));
  auto moved = applier.apply(item("fragment_move", {{"name", text("Debug Data")}, {"address", text("ram:70000008")}, {"end", text("ram:7000000f")}}));
  REQUIRE_MESSAGE(moved, (moved ? "" : moved.error().to_string()));
  // Outside memory, ModuleManager.move's NotFoundException.
  CHECK_FALSE(applier.apply(item("fragment_move", {{"name", text("Debug Data")}, {"address", text("ram:7000001f")}, {"end", text("ram:70000020")}})));
  // CompositeDB.doCheckedResolve: a pointer component is first resolved as one to undefined.
  auto defined = applier.apply(item("type_define", {{"kind", text("struct")},
                                                    {"path", text("/PE/WithPointer")},
                                                    {"members", Value::list({Value::object({{"type", text("pointer32")}, {"name", text("p")}})})}}));
  REQUIRE_MESSAGE(defined, (defined ? "" : defined.error().to_string()));
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"fragment", "type"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::string text_out;
  for (int c; (c = std::fgetc(out)) != EOF;) text_out += static_cast<char>(c);
  std::fclose(out);
  CHECK(text_out.find("\"path\":\"/rdata\",\"ranges\":[[\"ram:70000000\",\"ram:70000007\"],[\"ram:70000010\",\"ram:7000001f\"]]") != std::string::npos);
  CHECK(text_out.find("\"path\":\"/Debug Data\",\"ranges\":[[\"ram:70000008\",\"ram:7000000f\"]]") != std::string::npos);
  CHECK(text_out.find("\"path\":\"/undefined *32\"") != std::string::npos);
  CHECK(text_out.find("\"path\":\"/pointer32\"") != std::string::npos);
}

TEST_CASE("a type defined with its data is kept only where the data is made") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("block_create", {{"name", text("chpe")}, {"address", text("ram:70000000")}, {"length", Value::integer(32)}, {"fill", Value::integer(0)}})));
  // The same value either way round, its low bits set for the mask to take.
  REQUIRE(applier.apply(item("write_bytes", {{"address", text("ram:70000000")}, {"hex", Value::bytes({0x73, 0x00, 0x00, 0x73})}})));
  // PointerTypedefBuilder's image-base-relative pointer32, masked to ~3 (ImageChpeRangeEntry).
  auto offset = applier.apply(item("type_define", {{"kind", text("typedef")},
                                                   {"path", text("/pointer32 __((image-base-relative,mask(0xfffffffffffffffc)))")},
                                                   {"type", text("pointer32")},
                                                   {"auto_named", Value::boolean(true)},
                                                   {"pointer_type", Value::integer(1)},
                                                   {"offset_mask", Value::integer(-4)}}));
  REQUIRE_MESSAGE(offset, (offset ? "" : offset.error().to_string()));
  const auto entry = [&](const char* path) {
    return Value::object({{"kind", text("struct")},
                          {"path", text(path)},
                          {"members", Value::list({Value::object({{"type", text(*offset->as_text())}, {"name", text("StartOffset")}}),
                                                   Value::object({{"type", text("dword")}, {"name", text("Length")}})})}});
  };
  auto made = applier.apply(item("create_data", {{"address", text("ram:70000000")}, {"define", entry("/T/Range")}}));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  REQUIRE(made->as_text() != nullptr);
  CHECK(*made->as_text() == "/T/Range");
  // In the way of the first: refused, and its type never made.
  auto refused = applier.apply(item("create_data", {{"address", text("ram:70000004")}, {"define", entry("/T/Doomed")}}));
  REQUIRE_FALSE(refused);
  CHECK(refused.error().message.find("Conflicting data exists") != std::string::npos);
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"type", "ref"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::string text_out;
  for (int c; (c = std::fgetc(out)) != EOF;) text_out += static_cast<char>(c);
  std::fclose(out);
  CHECK(text_out.find("\"path\":\"/T/Range\"") != std::string::npos);
  CHECK(text_out.find("/T/Doomed") == std::string::npos);
  // The reference counts from the image base, after the mask.
  char to[64];
  std::snprintf(to, sizeof to, "\"to\":\"ram:%llx\"", static_cast<unsigned long long>(copy.program->image_base().offset + 0x73000070ULL));
  const std::size_t from = text_out.find("\"from\":\"ram:70000000\"");
  REQUIRE(from != std::string::npos);
  const std::size_t line = text_out.rfind('\n', from) + 1;
  CHECK(text_out.substr(line, text_out.find('\n', from) - line).find(to) != std::string::npos);
}

TEST_CASE("a forwarded export's thunk reaches a library's function") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // PeLoader.processExports: a function in EXTERNAL memory, thunking to the library's location.
  REQUIRE(applier.apply(item("block_create", {{"name", text("thunks")}, {"address", text("ram:70000000")}, {"length", Value::integer(16)}, {"fill", Value::integer(0)}})));
  REQUIRE(applier.apply(item("function_create", {{"entry", text("ram:70000000")}, {"last", text("ram:70000000")}, {"name", text("lib_ticks")}})));
  auto location = applier.apply(item("external_location", {{"library", text("KERNEL32.DLL")}, {"label", text("GetTickCount")}}));
  REQUIRE_MESSAGE(location, (location ? "" : location.error().to_string()));
  REQUIRE(location->as_text() != nullptr);
  // The same label again is the same location.
  auto again = applier.apply(item("external_location", {{"library", text("KERNEL32.DLL")}, {"label", text("GetTickCount")}}));
  REQUIRE(again);
  CHECK(*again->as_text() == *location->as_text());
  auto made = applier.apply(item("external_location_function", {{"address", text(*location->as_text())}}));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  auto thunk = applier.apply(item("function_thunk", {{"entry", text("ram:70000000")}, {"to", text(*location->as_text())}}));
  REQUIRE_MESSAGE(thunk, (thunk ? "" : thunk.error().to_string()));
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"function"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::string text_out;
  for (int c; (c = std::fgetc(out)) != EOF;) text_out += static_cast<char>(c);
  std::fclose(out);
  const std::size_t at = text_out.find("\"entry\":\"ram:70000000\"");
  REQUIRE(at != std::string::npos);
  const std::size_t line = text_out.rfind('\n', at) + 1;
  CHECK(text_out.substr(line, text_out.find('\n', at) - line).find("\"thunk_of\":\"" + *location->as_text() + "\"") != std::string::npos);
}

TEST_CASE("Edit External Location moves a location into a library and sets its label and address; adding one keeps its library's program") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const program::SymbolTable& symbols = copy.model->symbols();
  const auto library = [&](const std::string& name) -> const program::Symbol* {
    for (const program::Symbol& s : symbols.all()) {
      if (s.type == symbols.library_type && symbols.name(s) == name) return &s;
    }
    return nullptr;
  };
  REQUIRE(applier.apply(item("external_library", {{"name", text("libz.so")}, {"path", text("/libz.so")}})));
  // addExtLocation leaves the library's program as it is.
  auto location = applier.apply(item("external_location", {{"library", text("libz.so")}, {"label", text("inflate")}}));
  REQUIRE_MESSAGE(location, (location ? "" : location.error().to_string()));
  REQUIRE(library("libz.so") != nullptr);
  CHECK(library("libz.so")->library_path == std::optional<std::string>("/libz.so"));
  const std::string at = *location->as_text();
  const auto here = [&]() -> const program::Symbol* {
    const program::Address a = *changeset::parse_address(*copy.program, at);
    for (const program::Symbol& s : symbols.all()) {
      if (s.address == a) return &s;
    }
    return nullptr;
  };
  // Into a new library, under namespaces made there, at an address in it.
  const program::Address base = copy.program->image_base();
  auto edited = applier.apply(item("external_location_edit", {{"address", text(at)}, {"library", text(" libm.so ")}, {"label", text("a::b::deflate")}, {"location", text(base.str())}}));
  REQUIRE_MESSAGE(edited, (edited ? "" : edited.error().to_string()));
  REQUIRE(here() != nullptr);
  CHECK(symbols.path(*here()) == "libm.so::a::b::deflate");
  CHECK(here()->source == symbols.user_source);
  CHECK(here()->ext_program_address == std::optional<std::string>(program::ghidra_address_string(base)));
  CHECK(library("libz.so")->library_path == std::optional<std::string>("/libz.so"));
  // No label: a default name, which needs the address; then neither is refused.
  auto unnamed = applier.apply(item("external_location_edit", {{"address", text(at)}, {"library", text("libm.so")}, {"label", text("")}, {"location", text(base.str())}}));
  REQUIRE_MESSAGE(unnamed, (unnamed ? "" : unnamed.error().to_string()));
  CHECK(here()->source == symbols.default_source);
  CHECK(symbols.parent_namespace(*here()) == library("libm.so")->id);
  auto neither = applier.apply(item("external_location_edit", {{"address", text(at)}, {"library", text("libm.so")}}));
  REQUIRE_FALSE(neither);
  CHECK(neither.error().message.find("Either (or both)") != std::string::npos);
  // A library's program given with it.
  auto pathed = applier.apply(item("external_location_edit", {{"address", text(at)}, {"library", text("libm.so")}, {"label", text("sqrt")}, {"path", text("/libm.so")}}));
  REQUIRE_MESSAGE(pathed, (pathed ? "" : pathed.error().to_string()));
  CHECK(library("libm.so")->library_path == std::optional<std::string>("/libm.so"));
  CHECK(symbols.name(*here()) == "sqrt");
  CHECK_FALSE(here()->ext_program_address);
}

TEST_CASE("Move Library Up and Down renumber the search order; Delete External Program Name takes only an empty library") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const program::SymbolTable& symbols = copy.model->symbols();
  for (const char* name : {"liba.so", "libb.so", "libc.so"}) REQUIRE(applier.apply(item("external_library", {{"name", text(name)}})));
  // The order, by ordinal.
  const auto order = [&] {
    std::vector<std::pair<int, std::string>> all;
    for (const program::Symbol& s : symbols.all()) {
      if (s.type != symbols.library_type) continue;
      all.emplace_back(s.library_ordinal.value_or(-1), symbols.name(s));
    }
    std::ranges::sort(all);
    std::vector<std::string> names;
    for (auto& [ordinal, name] : all) names.push_back(name);
    return names;
  };
  const std::vector<std::string> before = order();
  REQUIRE(before.size() >= 3);
  CHECK(before.back() == "libc.so");
  // libc.so up to place 1, past the end clamped, and place 0 left to <EXTERNAL>.
  REQUIRE(applier.apply(item("library_order", {{"name", text("libc.so")}, {"ordinal", Value::integer(1)}})));
  CHECK(order()[1] == "libc.so");
  REQUIRE(applier.apply(item("library_order", {{"name", text("libc.so")}, {"ordinal", Value::integer(99)}})));
  CHECK(order().back() == "libc.so");
  if (order().front() == "<EXTERNAL>") {
    REQUIRE(applier.apply(item("library_order", {{"name", text("liba.so")}, {"ordinal", Value::integer(0)}})));
    CHECK(order().front() == "<EXTERNAL>");
  }
  CHECK_FALSE(applier.apply(item("library_order", {{"name", text("libc.so")}, {"ordinal", Value::integer(-1)}})));
  CHECK(applier.apply(item("library_order", {{"name", text("no_such.so")}, {"ordinal", Value::integer(1)}})));  // setLibraryOrdinal's -1
  // An empty library goes; one with a location stays.
  REQUIRE(applier.apply(item("external_location", {{"library", text("libb.so")}, {"label", text("held")}})));
  auto refused = applier.apply(item("library_remove", {{"name", text("libb.so")}}));
  REQUIRE_FALSE(refused);
  CHECK(refused.error().message.find("contains external locations") != std::string::npos);
  REQUIRE(applier.apply(item("library_remove", {{"name", text("liba.so")}})));
  const auto names = order();
  CHECK(std::ranges::find(names, "liba.so") == names.end());
  CHECK(std::ranges::find(names, "libb.so") != names.end());
  // The rest numbered again from 0 (LibrarySymbol.delete), so the last moves past the end as Ghidra's
  // does: a no-op (edit-check seed 69).
  std::vector<int> ordinals;
  for (const program::Symbol& s : symbols.all()) {
    if (s.type == symbols.library_type) ordinals.push_back(s.library_ordinal.value_or(-1));
  }
  std::ranges::sort(ordinals);
  for (std::size_t i = 0; i < ordinals.size(); ++i) CHECK(ordinals[i] == static_cast<int>(i));
  const std::string last = order().back();
  auto past = applier.apply(item("library_order", {{"name", text(last)}, {"ordinal", Value::integer(static_cast<std::int64_t>(ordinals.size()))}}));
  CHECK_MESSAGE(past, (past ? "" : past.error().message));
  CHECK(order().back() == last);
}

TEST_CASE("setEndian reaches components, and the components of components' components") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("block_create", {{"name", text("blob")}, {"address", text("ram:70000000")}, {"length", Value::integer(32)}, {"fill", Value::integer(0)}})));
  auto member = [](const char* type, const char* name) { return Value::object({{"type", text(type)}, {"name", text(name)}}); };
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/E/Inner")}, {"members", Value::list({member("dword", "x")})}})));
  auto outer = applier.apply(item("type_define", {{"kind", text("struct")},
                                                  {"path", text("/E/Outer")},
                                                  {"members", Value::list({member("dword", "a"), member("/E/Inner", "in"), member("/E/Inner[2]", "pairs"), member("byte[2]", "bytes")})}}));
  REQUIRE_MESSAGE(outer, (outer ? "" : outer.error().to_string()));
  REQUIRE(applier.apply(item("create_data", {{"address", text("ram:70000000")}, {"type", text("/E/Outer")}})));
  auto set = applier.apply(item("data_endian", {{"address", text("ram:70000000")}, {"big", Value::boolean(true)}}));
  REQUIRE_MESSAGE(set, (set ? "" : set.error().to_string()));
  CHECK_FALSE(applier.apply(item("data_endian", {{"address", text("ram:70000018")}})));

  auto types = program::DataTypeManager::load(*copy.program);
  REQUIRE(types);
  auto settings = program::DataSettings::load(*copy.program);
  REQUIRE(settings);
  auto endian = [&](const char* at) -> std::optional<std::int64_t> {
    const program::DataSettings::Value* v = settings->find(*types, *parse_address(*copy.program, at), 0, "endian");
    return v != nullptr ? v->number : std::nullopt;
  };
  CHECK(endian("ram:70000000") == 2);             // a
  CHECK(endian("ram:70000004") == std::nullopt);  // in.x: a component's own components keep theirs
  CHECK(endian("ram:70000008") == 2);             // pairs[0].x
  CHECK(endian("ram:7000000c") == 2);             // pairs[1].x
  CHECK(endian("ram:70000010") == 2);             // bytes, for its elements too
  CHECK(endian("ram:70000011") == std::nullopt);
}

TEST_CASE("a structure's component is replaced in place by a type as long") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("block_create", {{"name", text("heap")}, {"address", text("ram:70000000")}, {"length", Value::integer(16)}, {"fill", Value::integer(0)}})));
  auto member = [](const char* type, const char* name) { return Value::object({{"type", text(type)}, {"name", text(name)}}); };
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/H/Blob")}, {"members", Value::list({member("byte", "Size"), member("byte[3]", "Generic")})}})));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/H/Heap")}, {"members", Value::list({member("byte", "Reserved"), member("/H/Blob", "[1]")})}})));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/H/Sig")}, {"members", Value::list({member("byte", "Size"), member("word", "Flags"), member("byte", "Count")})}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text("ram:70000000")}, {"type", text("/H/Heap")}})));
  // CliStreamBlob.updateBlob: an address inside the heap's data, a type as long as what's there.
  auto replaced = applier.apply(item("struct_component_replace", {{"address", text("ram:70000001")}, {"type", text("/H/Sig")}, {"name", text("Sig_1")}, {"comment", text("typed")}}));
  REQUIRE_MESSAGE(replaced, (replaced ? "" : replaced.error().to_string()));
  CHECK_FALSE(applier.apply(item("struct_component_replace", {{"address", text("ram:70000000")}, {"type", text("word")}})));  // longer than the byte there
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"type"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::string text_out;
  for (int c; (c = std::fgetc(out)) != EOF;) text_out += static_cast<char>(c);
  std::fclose(out);
  CHECK(text_out.find("\"name\":\"Sig_1\",\"type\":\"/H/Sig\",\"comment\":\"typed\"") != std::string::npos);
}

TEST_CASE("a packed structure's bit-fields lie where Ghidra packs them") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // Members as {type, name, bits or -1}; and Ghidra 12.2's layout under Xtensa's (gcc's) rules:
  // {offset, length, bit offset or -1, bit size}, then the length and alignment.
  struct Member {
    const char* type;
    const char* name;
    int bits;
  };
  struct Expected {
    int offset, length, bit_offset, bit_size;
  };
  struct Case {
    const char* name;
    std::vector<Member> members;
    std::vector<Expected> layout;
    int length, alignment;
  };
  const std::vector<Case> cases = {
      {"S1", {{"dword", "a", 31}, {"dword", "b", 1}}, {{0, 4, 0, 31}, {3, 1, 7, 1}}, 4, 4},
      {"S2", {{"byte", "c", -1}, {"int", "a", 3}, {"int", "b", 30}, {"short", "d", -1}}, {{0, 1, -1, 0}, {1, 1, 0, 3}, {4, 4, 0, 30}, {8, 2, -1, 0}}, 12, 4},
      {"S3",
       {{"int", "a", 4}, {"char", "b", 2}, {"int", "z", 0}, {"short", "c", 9}, {"longlong", "x", -1}, {"int", "y", 7}},
       {{0, 1, 0, 4}, {0, 1, 4, 2}, {4, 0, 0, 0}, {4, 2, 0, 9}, {8, 8, -1, 0}, {16, 1, 0, 7}},
       24,
       8},
      {"S4",
       {{"char", "c", -1}, {"short", "s", 5}, {"int", "i", 20}, {"char", "z", 0}, {"char", "e", -1}},
       {{0, 1, -1, 0}, {1, 1, 0, 5}, {4, 3, 0, 20}, {7, 0, 0, 0}, {7, 1, -1, 0}},
       8,
       4},
  };
  for (const Case& c : cases) {
    Value::List members;
    for (const Member& m : c.members) {
      Value::Object o{{"type", text(m.type)}, {"name", text(m.name)}};
      if (m.bits >= 0) o.emplace_back("bits", Value::integer(m.bits));
      members.push_back(Value::object(std::move(o)));
    }
    auto made = applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text(std::string("/packing/") + c.name)}, {"packing", Value::integer(0)},
                                                   {"members", Value::list(std::move(members))}}));
    REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  }
  std::FILE* out = std::tmpfile();
  REQUIRE(out != nullptr);
  program::DumpOptions dump;
  dump.kinds = {"type"};
  program::dump_jsonl(*copy.program, out, dump);
  std::rewind(out);
  std::string text_out;
  for (int c; (c = std::fgetc(out)) != EOF;) text_out += static_cast<char>(c);
  std::fclose(out);
  for (const Case& c : cases) {
    CAPTURE(c.name);
    const std::size_t at = text_out.find(std::string("\"path\":\"/packing/") + c.name + "\"");
    REQUIRE(at != std::string::npos);
    const std::string line = text_out.substr(at, text_out.find('\n', at) - at);
    CHECK(line.find("\"len\":" + std::to_string(c.length) + ",\"align\":" + std::to_string(c.alignment) + ",") != std::string::npos);
    CHECK(line.find("\"packing\":\"DEFAULT\"") != std::string::npos);
    std::size_t from = 0;
    for (std::size_t i = 0; i < c.layout.size(); ++i) {
      const Expected& e = c.layout[i];
      const Member& m = c.members[i];
      std::string want = "{\"offset\":" + std::to_string(e.offset) + ",\"len\":" + std::to_string(e.length) + ",\"name\":";
      want += m.bits == 0 ? std::string("null") : std::string("\"") + m.name + "\"";
      want += std::string(",\"type\":\"/") + m.type + (m.bits >= 0 ? ":" + std::to_string(m.bits) : "") + "\"";
      if (e.bit_offset >= 0) want += ",\"bit_offset\":" + std::to_string(e.bit_offset) + ",\"bit_size\":" + std::to_string(e.bit_size);
      CAPTURE(want);
      const std::size_t found = line.find(want, from);
      CHECK(found != std::string::npos);
      if (found != std::string::npos) from = found + want.size();
    }
  }
}

namespace {

/// What a DataTypeManager holds, every field, then what it lists.
std::string described(const program::DataTypeManager& m) {
  std::string s;
  for (const program::DataTypeRecord& t : m.all()) {
    s += std::to_string(t.id) + " " + std::to_string(static_cast<int>(t.kind)) + " " + t.name + " " + std::to_string(t.category) + " " +
         std::to_string(t.length) + " " + std::to_string(t.target) + " " + std::to_string(t.count) + " " + std::to_string(t.is_union) + " " +
         std::to_string(t.num_components) + " " + std::to_string(t.alignment) + " " + std::to_string(t.packing) + "\n";
    for (const program::TypeComponent& c : t.components) {
      s += "  c " + std::to_string(c.offset) + " " + std::to_string(c.length) + " " + std::to_string(c.type) + " " + c.name.value_or("-") + " " +
           c.comment.value_or("-") + " " + std::to_string(c.ordinal) + " " + std::to_string(c.key) + "\n";
    }
    for (const program::TypeParameter& p : t.params) s += "  p " + std::to_string(p.type) + " " + p.name.value_or("-") + " " + std::to_string(p.ordinal) + "\n";
    for (const auto& [name, value] : t.values) s += "  v " + name + " " + std::to_string(value) + "\n";
  }
  for (const program::DataTypeRecord* t : m.listed()) s += "listed " + m.path(t->id) + "\n";
  return s;
}

}  // namespace

TEST_CASE("types kept up to date step by step are what a load reads") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto same = [&](const char* after) {
    auto loaded = program::DataTypeManager::load(*copy.program);
    REQUIRE(loaded);
    CAPTURE(after);
    CHECK(described(copy.model->types()) == described(*loaded));
    // Editor::parse_type's lookup, as the first of listed() by name or path.
    for (const program::DataTypeRecord* t : loaded->listed()) {
      for (const std::string& text : {t->name, loaded->path(t->id)}) {
        if (text.empty()) continue;
        const program::DataTypeRecord* first = nullptr;
        for (const program::DataTypeRecord* u : loaded->listed()) {
          if (u->name == text || loaded->path(u->id) == text) {
            first = u;
            break;
          }
        }
        const program::DataTypeRecord* found = copy.model->types().listed_named(text);
        CHECK_MESSAGE((found == nullptr ? 0 : found->id) == (first == nullptr ? 0 : first->id), text);
      }
    }
  };
  auto member = [](const char* type, const char* name) { return Value::object({{"type", text(type)}, {"name", text(name)}}); };
  (void)copy.model->types().listed_named("byte");  // the indexes made, to be kept up to date
  REQUIRE(applier.apply(item("block_create", {{"name", text("heap")}, {"address", text("ram:70000000")}, {"length", Value::integer(64)}, {"fill", Value::integer(0)}})));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/H/Blob")}, {"members", Value::list({member("byte", "Size"), member("byte[3]", "Generic")})}})));
  same("a structure with an array");
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/H/Heap")},
                                             {"members", Value::list({member("byte", "Reserved"), member("/H/Blob", "[1]"), member("/H/Blob *", "Next")})}})));
  same("a structure with a pointer");
  REQUIRE(applier.apply(item("type_define", {{"kind", text("enum")}, {"path", text("/T/Color")}, {"length", Value::integer(1)},
                                             {"values", Value::list({Value::object({{"name", text("RED")}, {"value", Value::integer(2)}})})}})));
  same("an enum");
  REQUIRE(applier.apply(item("type_define", {{"kind", text("typedef")}, {"path", text("/T/Size")}, {"type", text("dword")}})));
  same("a typedef");
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/H/Sig")}, {"members", Value::list({member("byte", "Size"), member("word", "Flags"), member("byte", "Count")})}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text("ram:70000000")}, {"type", text("/H/Heap")}})));
  same("data");
  REQUIRE(applier.apply(item("struct_component_replace", {{"address", text("ram:70000001")}, {"type", text("/H/Sig")}, {"name", text("Sig_1")}, {"comment", text("typed")}})));
  same("a component replaced");
  // A name that's taken in another category, and the same path's second definition.
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/T/Sig")}, {"members", Value::list({member("dword", "x")})}})));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/H/Sig")}, {"members", Value::list({member("qword", "y")})}})));
  same("names twice");
  REQUIRE(copy.editor->undo());
  copy.model->apply(copy.editor->changes());
  same("an undo");
}

// SourceFileManagerDB's refusals and the address-range edits that cut entries, as its Java has them.
TEST_CASE("a reader sharing the listing's instructions reads its tables, and follows each change the listing takes in") {
  Copy copy;
  if (!copy.open()) return;
  const program::InstructionReader& owner = copy.model->instruction_reader();
  auto shared = program::InstructionReader::sharing(owner);
  REQUIRE(shared);
  CHECK(&shared->all() == &owner.all());
  REQUIRE_FALSE(owner.all().empty());
  const program::Address at = owner.all().begin()->first;
  auto first = shared->get(*shared->find(at));
  REQUIRE(first);
  const std::string mnemonic = first->mnemonic;
  const int length = first->length;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto apply = [&](std::string op, Value::Object fields) {
    auto r = applier.apply(item(std::move(op), std::move(fields)));
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
    shared->apply(copy.editor->changes());
  };
  // Cleared: gone for both.
  const program::Address end{at.space, at.offset + static_cast<std::uint64_t>(length - 1)};
  apply("clear", {{"address", text(at.str())}, {"end", text(end.str())}});
  CHECK(owner.find(at) == nullptr);
  CHECK(shared->find(at) == nullptr);
  // Made again: the sharing reader parses what's there now, as the listing's does.
  apply("disassemble", {{"address", text(at.str())}});
  REQUIRE(shared->find(at) != nullptr);
  auto again = shared->get(*shared->find(at));
  REQUIRE(again);
  CHECK(again->mnemonic == mnemonic);
  CHECK(again->length == length);
}

TEST_CASE("what the disassembler remembers of the instructions it lays down is kept within bounds") {
  Copy copy;
  if (!copy.open()) return;
  program::InstructionReader& reader = copy.model->instruction_reader();
  REQUIRE_FALSE(reader.all().empty());
  const program::InstructionReader::Stored& first = reader.all().begin()->second;
  auto parsed = reader.get(first);
  REQUIRE(parsed);
  // A program's worth of instructions, each remembered as it's laid down, with its p-code.
  for (std::uint64_t i = 0; i < 100000; ++i) {
    program::Instruction one = *parsed;
    const program::Address at{first.address.space, first.address.offset + i * 4};
    one.address = at;
    reader.remember(std::move(one), first.prototype);
    reader.remember_pcode(at, {});
  }
  CHECK(reader.parsed_kept() <= std::size_t{1} << 16);
}

TEST_CASE("source files and the source map are kept as SourceFileManagerDB keeps them") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto apply = [&](std::string op, Value::Object fields) {
    auto r = applier.apply(item(std::move(op), std::move(fields)));
    if (r) copy.model->apply(copy.editor->changes());
    return r;
  };
  const auto refusal = [&](std::string op, Value::Object fields) {
    const std::string prefix = op + ": ";
    auto r = apply(std::move(op), std::move(fields));
    if (r) return std::string("<applied>");
    return r.error().message.starts_with(prefix) ? r.error().message.substr(prefix.size()) : r.error().message;
  };
  const auto entries = [&] {
    std::FILE* out = std::tmpfile();
    REQUIRE(out != nullptr);
    program::DumpOptions dump;
    dump.kinds = {"srcfile", "srcmap"};
    program::dump_jsonl(*copy.program, out, dump);
    std::rewind(out);
    std::string text_out, line;
    for (int c; (c = std::fgetc(out)) != EOF;) {
      line += static_cast<char>(c);
      if (c != '\n') continue;
      if (line.find("\"/src/") != std::string::npos) text_out += line;  // the program's own come from its DWARF
      line.clear();
    }
    std::fclose(out);
    return text_out;
  };
  for (const auto& [name, at] : {std::pair{"src_a", "ram:70000000"}, std::pair{"src_b", "ram:70000010"}}) {
    REQUIRE(apply("block_create", {{"name", text(name)}, {"address", text(at)}, {"length", Value::integer(16)}, {"fill", Value::integer(0)}}));
  }
  const Value::Object main_c = {{"path", text("/src/./lib/../main.c")}};
  const auto with = [](Value::Object fields, Value::Object more) {
    for (auto& field : more) fields.push_back(std::move(field));
    return fields;
  };
  auto added = apply("source_file_add", main_c);
  REQUIRE(added);
  REQUIRE(added->as_bool() != nullptr);
  CHECK(*added->as_bool());
  CHECK_FALSE(*apply("source_file_add", main_c)->as_bool());  // there already
  CHECK(refusal("source_file_add", {{"path", text("main.c")}}) == "path not valid: Relative path in absolute URI: file:main.c");

  const auto entry = [&](int line, const char* at, int length) {
    return with(main_c, {{"line", Value::integer(line)}, {"address", text(at)}, {"length", Value::integer(length)}});
  };
  // One over both blocks; then again, which keeps the one there.
  REQUIRE(apply("source_map_add", entry(10, "ram:70000008", 16)));
  REQUIRE(apply("source_map_add", entry(10, "ram:70000008", 16)));
  REQUIRE(apply("source_map_add", entry(11, "ram:70000008", 16)));  // the same base and length: fine
  CHECK(refusal("source_map_add", entry(12, "ram:70000008", 4)) == "new entry must have the same length as existing entry");
  CHECK(refusal("source_map_add", entry(12, "ram:70000004", 8)) == "new entry would overlap entry /src/main.c:11 @ 70000008 (16)");
  CHECK(refusal("source_map_add", entry(12, "ram:70000017", 2)) == "new entry would overlap entry /src/main.c:11 @ 70000008 (16)");
  CHECK(refusal("source_map_add", entry(12, "ram:70000010", 4)) == "new entry would overlap entry /src/main.c:11 @ 70000008 (16)");
  CHECK(refusal("source_map_add", entry(12, "ram:7000001c", 16)) == "7000001c,7000002b spans undefined memory");
  CHECK(refusal("source_map_add", entry(12, "ram:70001000", 1)) == "70001000 is not in a defined memory block");
  CHECK(refusal("source_map_add", entry(-1, "ram:70000000", 1)) == "lineNumber cannot be negative");
  CHECK(refusal("source_map_add", entry(12, "ram:70000000", -1)) == "length cannot be negative");
  CHECK(refusal("source_map_add", {{"path", text("/a.c")}, {"line", Value::integer(1)}, {"address", text("ram:70000000")}, {"length", Value::integer(1)}}) ==
        "/a.c not associated with program");
  // Entries of no length can share an address with anything.
  REQUIRE(apply("source_map_add", entry(20, "ram:70000008", 0)));
  REQUIRE(apply("source_map_add", entry(20, "ram:70000008", 0)));
  REQUIRE(apply("source_map_add", entry(21, "ram:70000004", 4)));
  CHECK(entries() ==
        "{\"t\":\"srcfile\",\"path\":\"/src/main.c\",\"id_type\":\"NONE\",\"id\":\"\"}\n"
        "{\"t\":\"srcmap\",\"file\":\"/src/main.c\",\"line\":21,\"a\":\"ram:70000004\",\"len\":4}\n"
        "{\"t\":\"srcmap\",\"file\":\"/src/main.c\",\"line\":10,\"a\":\"ram:70000008\",\"len\":16}\n"
        "{\"t\":\"srcmap\",\"file\":\"/src/main.c\",\"line\":11,\"a\":\"ram:70000008\",\"len\":16}\n"
        "{\"t\":\"srcmap\",\"file\":\"/src/main.c\",\"line\":20,\"a\":\"ram:70000008\",\"len\":0}\n");

  // The listing took each step's entries in as they came: what reading them again gives.
  const auto read_again = [&] {
    auto entries = copy.program->source_map();
    REQUIRE(entries);
    std::ranges::sort(*entries, [](const auto& x, const auto& y) { return std::tie(x.base, x.key) < std::tie(y.base, y.key); });
    return *entries;
  };
  CHECK(copy.model->source_map() == read_again());
  // The listing has them too: the hover names each row's entry, in address order.
  const auto at = copy.program->addresses().parse("ram:70000008");
  REQUIRE(at);
  CHECK(copy.model->source_map_hover(*at, 0) == "/src/main.c:10");
  CHECK(copy.model->source_map_hover(*at, 2) == "/src/main.c:20");
  CHECK_FALSE(copy.model->source_map_hover(*at, 3));

  // A block that goes cuts what reaches past it; one that moves takes what's within it.
  REQUIRE(apply("block_remove", {{"name", text("src_a")}}));
  CHECK(entries() ==
        "{\"t\":\"srcfile\",\"path\":\"/src/main.c\",\"id_type\":\"NONE\",\"id\":\"\"}\n"
        "{\"t\":\"srcmap\",\"file\":\"/src/main.c\",\"line\":11,\"a\":\"ram:70000010\",\"len\":8}\n"
        "{\"t\":\"srcmap\",\"file\":\"/src/main.c\",\"line\":10,\"a\":\"ram:70000010\",\"len\":8}\n");
  REQUIRE(apply("block_move", {{"name", text("src_b")}, {"to", text("ram:70100000")}}));
  CHECK(entries().find("\"line\":10,\"a\":\"ram:70100000\",\"len\":8") != std::string::npos);
  CHECK(copy.model->source_map() == read_again());

  // Removing looks on past the base; a transfer moves each entry; a file takes its entries with it.
  auto gone = apply("source_map_remove", entry(10, "ram:70000000", 8));
  REQUIRE(gone);
  CHECK(*gone->as_bool());
  const Value::Object other = {{"path", text("/src/other.c")}, {"id_type", text("md5")}, {"identifier", Value::bytes(std::vector<std::uint8_t>(16, 0xab))}};
  REQUIRE(apply("source_file_add", other));
  Value::Object transfer = main_c;
  transfer.emplace_back("to_path", text("/src/other.c"));
  transfer.emplace_back("to_id_type", text("md5"));
  transfer.emplace_back("to_identifier", Value::bytes(std::vector<std::uint8_t>(16, 0xab)));
  REQUIRE(apply("source_map_transfer", transfer));
  CHECK(entries().find("{\"t\":\"srcmap\",\"file\":\"/src/other.c\",\"line\":11,\"a\":\"ram:70100000\",\"len\":8}") != std::string::npos);
  CHECK(entries().find("\"file\":\"/src/main.c\",\"line\"") == std::string::npos);
  CHECK(copy.model->source_map() == read_again());
  REQUIRE(apply("source_file_remove", other));
  CHECK(entries() == "{\"t\":\"srcfile\",\"path\":\"/src/main.c\",\"id_type\":\"NONE\",\"id\":\"\"}\n");
  CHECK(copy.model->source_map() == read_again());
  // Undo brings the file and its entry back.
  REQUIRE(copy.editor->undo());
  copy.model->apply(copy.editor->changes());
  CHECK(entries().find("{\"t\":\"srcmap\",\"file\":\"/src/other.c\",\"line\":11,\"a\":\"ram:70100000\",\"len\":8}") != std::string::npos);
  CHECK(copy.model->source_map() == read_again());
}

// DataTypeManagerDB.resolve of an archive's types, as Ghidra 12.2 resolved the same.
TEST_CASE("archive types resolve as DataTypeManagerDB resolves them") {
  Copy copy;
  if (!copy.open()) return;
  const std::filesystem::path typeinfo = test::real_ghidra()->root / "Ghidra" / "Features" / "Base" / "data" / "typeinfo";
  const std::string clib = (typeinfo / "generic" / "generic_clib.gdt").string(), clib64 = (typeinfo / "generic" / "generic_clib_64.gdt").string();
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto resolve = [&](const std::string& archive, std::string type, std::string handler = "default") {
    auto r = applier.apply(item("type_from_archive", {{"archive", text(archive)}, {"type", text(std::move(type))}, {"handler", text(std::move(handler))}}));
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
    copy.model->apply(copy.editor->changes());
    REQUIRE(r->as_text() != nullptr);
    return *r->as_text();
  };
  CHECK(resolve(clib, "/stdio.h/FILE") == "/stdio.h/FILE");
  CHECK(resolve(clib, "/stdio.h/FILE") == "/stdio.h/FILE");  // found again by its archive and universal id
  // The 64-bit archive's stack_st calls through a function of another name: not equivalent, so a
  // .conflict, unless the handler keeps what's there.
  CHECK(resolve(clib, "/stack.h/stack_st") == "/stack.h/stack_st");
  CHECK(resolve(clib64, "/stack.h/stack_st") == "/stack.h/stack_st.conflict");
  CHECK(resolve(clib64, "/stack.h/stack_st", "keep") == "/stack.h/stack_st.conflict");  // its own again
  CHECK(resolve(clib64, "/stack.h/_STACK", "keep") == "/stack.h/_STACK");
  // Both archives are recorded, by their universal ids.
  std::set<std::int64_t> archives;
  REQUIRE(copy.program->db().find_table("Data Type Archive IDs") != nullptr);
  (void)copy.program->db().scan(*copy.program->db().find_table("Data Type Archive IDs"), [&](const db::Record& r) {
    archives.insert(r.key.integer);
    return true;
  });
  CHECK(archives.contains(2644097909188870631));  // generic_clib's database id
  CHECK(archives.contains(3193699959493190971));  // generic_clib_64's
  // A type that takes a built-in's name elsewhere makes the name ambiguous to DataTypeParser.
  REQUIRE(copy.editor->parse_type("byte"));
  CHECK(resolve((typeinfo / "win32" / "windows_vs12_64.gdt").string(), "/rpcndr.h/byte") == "/rpcndr.h/byte");
  auto ambiguous = copy.editor->parse_type("byte");
  REQUIRE_FALSE(ambiguous);
  CHECK(ambiguous.error().message == "Unrecognized data type of \"byte\"");
  CHECK(copy.editor->parse_type("unsigned char"));  // C's names stay the built-ins
}

// The type edit check's finds: replaceDataType and remove as Ghidra's DB objects do them.

TEST_CASE("a type isn't replaced by what depends on it, even a pointer the replace made") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/beta", "members": [{"type": "int"}]}
{"op": "type_replace", "type": "/beta", "with": "/beta*"})");
  REQUIRE(run.failed.contains(1));
  CHECK(run.failed[1] == "Replace failed: beta * depends on beta");
  CHECK(run.editor->types().listed_named("/beta") != nullptr);
}

TEST_CASE("a pointer moved to the replacement's category by its old name, taken there, ends the replace") {
  // PointerDB.dataTypeReplaced moves "beta *" from /x to / before it points at gamma, and / has a
  // "beta *" of its own.
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/x/beta", "members": [{"type": "int"}]}
{"op": "type_define", "kind": "struct", "path": "/beta", "members": [{"type": "int"}]}
{"op": "type_resolve", "type": "/x/beta*"}
{"op": "type_resolve", "type": "/beta*"}
{"op": "type_define", "kind": "struct", "path": "/gamma", "members": [{"type": "short"}]}
{"op": "type_replace", "type": "/x/beta", "with": "/gamma"})");
  REQUIRE(run.failed.contains(5));
  CHECK(run.failed[5] == "ghidra.util.exception.DuplicateNameException: DataType named beta * already exists in category /");
  CHECK(run.editor->types().listed_named("/x/beta") != nullptr);
}

TEST_CASE("a union's member takes the replacement's length") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/big", "members": [{"type": "int"}, {"type": "int"}, {"type": "int"}]}
{"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "/big", "name": "m"}, {"type": "char", "name": "c"}]}
{"op": "type_replace", "type": "/big", "with": "char"})");
  CHECK(run.failed.empty());
  const program::DataTypeManager& types = run.editor->types();
  const program::DataTypeRecord* u = types.listed_named("/u");
  REQUIRE(u != nullptr);
  CHECK(member(*u, "m").length == 1);
  CHECK(types.path(member(*u, "m").type) == "/char");
  CHECK(types.length(u->id) == 1);
}

TEST_CASE("a type being replaced doesn't take the replacement of its own members") {
  // Its pointer is replaced in turn by longlong's, and the type holding it is going
  // (deleteStarted).
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/rec", "members": [{"type": "int"}]}
{"op": "type_member_add", "type": "/rec", "member": "/rec*", "name": "next"}
{"op": "type_resolve", "type": "longlong*"}
{"op": "type_replace", "type": "/rec", "with": "longlong"})");
  CHECK(run.failed.empty());
  CHECK(run.editor->types().listed_named("/rec") == nullptr);
  CHECK(run.editor->types().listed_named("/rec *") == nullptr);
}

TEST_CASE("a structure holding a type and a pointer to it takes the replacement's pointer") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/d", "members": [{"type": "int"}, {"type": "int"}]}
{"op": "type_resolve", "type": "word*"}
{"op": "type_define", "kind": "struct", "path": "/a", "packing": 0, "members": [{"type": "/d", "name": "m"}, {"type": "/d*", "name": "p"}]}
{"op": "type_replace", "type": "/d", "with": "word"})");
  CHECK(run.failed.empty());
  const program::DataTypeManager& types = run.editor->types();
  const program::DataTypeRecord* a = types.listed_named("/a");
  REQUIRE(a != nullptr);
  CHECK(types.path(member(*a, "m").type) == "/word");
  CHECK(types.path(member(*a, "p").type) == "/word *");
}

TEST_CASE("a bit-field keeps its integer from removal, and takes it when its typedef goes") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "typedef", "path": "/t", "type": "int"}
{"op": "type_define", "kind": "struct", "path": "/s", "packing": 0, "members": [{"type": "char", "bits": 4, "name": "c"}, {"type": "/t", "bits": 3, "name": "t"}]}
{"op": "type_delete", "type": "/char"}
{"op": "type_delete", "type": "/t"})");
  CHECK(run.failed.empty());
  const program::DataTypeManager& types = run.editor->types();
  // "retained for use by defined bitfields"
  CHECK(types.listed_named("/char") != nullptr);
  CHECK(types.listed_named("/t") == nullptr);
  const program::DataTypeRecord* s = types.listed_named("/s");
  REQUIRE(s != nullptr);
  const auto base = [&](std::string_view name) {
    const auto b = program::layout::bitfield_base(member(*s, name).type);
    return b ? types.path(*b) : std::string("none");
  };
  CHECK(base("c") == "/char");
  CHECK(base("t") == "/int");
  CHECK(member(*s, "t").comment == std::optional<std::string>("Type 't' was deleted"));
}

TEST_CASE("an enum's bit-field needs its unsigned type in the manager for the enum to go") {
  // getUnsignedDataType(1) is byte, not this manager's: blockDataTypeRemoval refuses it.
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 1, "values": [{"name": "A", "value": 1}]}
{"op": "type_define", "kind": "struct", "path": "/s", "packing": 0, "members": [{"type": "/e", "bits": 2, "name": "f"}]}
{"op": "type_delete", "type": "/e"})");
  REQUIRE(run.failed.contains(2));
  CHECK(run.failed[2] == "Datatype instance is not associated with this manager");
  CHECK(run.editor->types().listed_named("/e") != nullptr);
}

TEST_CASE("a type op's path names a type the manager holds; a bare name may be a built-in it doesn't") {
  ArchiveRun run = archive_with(R"({"op": "type_delete", "type": "/uint"}
{"op": "type_delete", "type": "uint"})");
  REQUIRE(run.failed.contains(0));
  CHECK(run.failed[0] == "no data type called /uint");
  CHECK_FALSE(run.failed.contains(1));
}

TEST_CASE("a structure's and a union's members are inserted, deleted and cleared, and their layout set, as the DB objects do") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}, {"type": "short", "name": "b"}, {"type": "char", "name": "c"}]}
{"op": "type_member_insert", "type": "/s", "ordinal": 1, "member": "char", "name": "x"}
{"op": "type_member_delete", "type": "/s", "ordinals": [1, 3]}
{"op": "type_member_clear", "type": "/s", "ordinal": 0}
{"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "int", "name": "a"}]}
{"op": "type_bitfield_insert", "type": "/u", "ordinal": 0, "base": "int", "bits": 3, "name": "f"}
{"op": "type_member_clear", "type": "/u", "ordinal": 0}
{"op": "type_packing", "type": "/u", "packing": 0}
{"op": "type_packing", "type": "/u", "packing": "default"}
{"op": "type_alignment", "type": "/u", "alignment": "machine"}
{"op": "type_length", "type": "/s", "length": 3})");
  // A union has nothing to clear, and packing is "disabled", "default" or a positive value.
  CHECK(run.failed.size() == 2);
  CHECK(run.failed.contains(6));
  CHECK(run.failed.contains(7));
  const program::DataTypeManager& types = run.editor->types();
  const program::DataTypeRecord* s = types.listed_named("/s");
  REQUIRE(s != nullptr);
  // a, x, b, c; then x and c gone; a cleared; then cut to 3 bytes, which takes b (at 4) too.
  CHECK(s->components.empty());
  CHECK(types.length(s->id) == 3);
  const program::DataTypeRecord* u = types.listed_named("/u");
  REQUIRE(u != nullptr);
  REQUIRE(u->components.size() == 2);
  CHECK(program::type_kind(u->components[0].type) == program::TypeKind::BitField);
  CHECK(u->components[0].name == std::optional<std::string>("f"));
  CHECK(u->packing == 0);
  CHECK(u->min_alignment == -1);
}

TEST_CASE("a union's bit-field on an enum is the enum's child, so the enum's removal reaches it") {
  // getUnsignedDataType(4) is uint, which this archive doesn't hold: the removal is refused.
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 4, "values": [{"name": "A", "value": 1}]}
{"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "char", "name": "c"}]}
{"op": "type_bitfield_insert", "type": "/u", "ordinal": 0, "base": "/e", "bits": 3, "name": "f"}
{"op": "type_delete", "type": "/e"})");
  REQUIRE(run.failed.contains(3));
  CHECK(run.failed[3] == "Datatype instance is not associated with this manager");
}

TEST_CASE("what holds a structure left empty follows whether it's packed, as usesZeroLengthComponent says") {
  // Packed and empty it's zero-length; not packed and empty it's not yet defined, a byte long.
  // (Ghidra's answer for this ChangeSet, from the type oracle.)
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/np", "members": [{"type": "int", "name": "a"}]}
{"op": "type_define", "kind": "struct", "path": "/pk", "packing": 0, "members": [{"type": "int", "name": "a"}]}
{"op": "type_define", "kind": "struct", "path": "/h", "members": [{"type": "char", "name": "c"}, {"type": "/np", "name": "m"}]}
{"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "/pk", "name": "m"}, {"type": "char", "name": "c"}]}
{"op": "type_member_delete", "type": "/np", "ordinals": [0]}
{"op": "type_member_delete", "type": "/pk", "ordinals": [0]})");
  CHECK(run.failed.empty());
  const program::DataTypeManager& types = run.editor->types();
  const program::DataTypeRecord* h = types.listed_named("/h");
  REQUIRE(h != nullptr);
  CHECK(member(*h, "m").length == 1);
  CHECK(types.length(h->id) == 5);
  const program::DataTypeRecord* u = types.listed_named("/u");
  REQUIRE(u != nullptr);
  CHECK(member(*u, "m").length == 0);
}

TEST_CASE("a packed structure takes a bit-field by ordinal, not at an offset") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "packing": 0, "members": [{"type": "int", "name": "a"}]}
{"op": "type_bitfield_insert", "type": "/s", "offset": 2, "byte_width": 1, "bit_offset": 0, "base": "char", "bits": 3}
{"op": "type_bitfield_insert", "type": "/s", "ordinal": 0, "base": "char", "bits": 3, "name": "f"})");
  REQUIRE(run.failed.contains(1));
  CHECK(run.failed[1] == "a packed structure takes a bit-field by ordinal, not at an offset");
  CHECK_FALSE(run.failed.contains(2));
}

TEST_CASE("a bit-field of no bits takes no room when added (BitFieldDataType.isZeroLength)") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "uchar", "name": "m"}]}
{"op": "type_bitfield_insert", "type": "/s", "base": "longlong", "bits": 0})");
  CHECK(run.failed.empty());
  const program::DataTypeRecord* s = run.editor->types().listed_named("/s");
  REQUIRE(s != nullptr);
  REQUIRE(s->components.size() == 2);
  CHECK(s->components[1].length == 0);
  CHECK(run.editor->types().length(s->id) == 1);
}

TEST_CASE("a bit-field whose base is gone reads as int, and what holds it can still be edited") {
  // float can't be a bit-field's base, so replacing the enum leaves the bit-field on it.
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "enum", "path": "/g", "length": 4, "values": []}
{"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "char", "name": "c"}]}
{"op": "type_bitfield_insert", "type": "/u", "ordinal": 0, "base": "/g", "bits": 1, "name": "f"}
{"op": "type_replace", "type": "/g", "with": "float"}
{"op": "type_member_add", "type": "/u", "member": "short", "name": "s"})");
  CHECK(run.failed.empty());
  const program::DataTypeRecord* u = run.editor->types().listed_named("/u");
  REQUIRE(u != nullptr);
  CHECK(u->components.size() == 3);
}

TEST_CASE("a packed union aligns a bit-field as its base") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 8, "values": []}
{"op": "type_define", "kind": "union", "path": "/u", "packing": 0, "members": [{"type": "char", "name": "c"}]}
{"op": "type_bitfield_insert", "type": "/u", "ordinal": 1, "base": "/e", "bits": 8, "name": "f"})");
  CHECK(run.failed.empty());
  const program::DataTypeRecord* u = run.editor->types().listed_named("/u");
  REQUIRE(u != nullptr);
  CHECK(u->alignment == 8);
  CHECK(run.editor->types().length(u->id) == 8);
}

TEST_CASE("packing an empty structure tells what holds it of no new size, its length being the same") {
  // Not packed and empty it's a byte in /h; packed it would be none, but repack(false, true)
  // only tells of a new length or alignment.
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/p", "members": []}
{"op": "type_define", "kind": "struct", "path": "/h", "members": [{"type": "int", "name": "n"}, {"type": "/p", "name": "m"}]}
{"op": "type_packing", "type": "/p", "packing": "default"})");
  CHECK(run.failed.empty());
  const program::DataTypeRecord* h = run.editor->types().listed_named("/h");
  REQUIRE(h != nullptr);
  CHECK(member(*h, "m").length == 1);
  CHECK(run.editor->types().length(h->id) == 5);
}

TEST_CASE("an enum's values are added and removed as EnumDB does") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 1, "values": [{"name": "A", "value": 1}]}
{"op": "type_enum_add", "type": "/e", "name": "B", "value": 2, "comment": "  "}
{"op": "type_enum_add", "type": "/e", "name": "C", "value": 3, "comment": "third"}
{"op": "type_enum_add", "type": "/e", "name": "A", "value": 4}
{"op": "type_enum_add", "type": "/e", "name": "D", "value": 256}
{"op": "type_enum_remove", "type": "/e", "name": "A"}
{"op": "type_enum_remove", "type": "/e", "name": "Z"})");
  // A name it has, and a value past a byte, are refused; removing a name it hasn't does nothing.
  CHECK(run.failed.size() == 2);
  CHECK(run.failed[3] == "A already exists in this enum");
  CHECK(run.failed[4] == "Attempted to add a value outside the range for this enum: (-128, 255): 256");
  const program::DataTypeRecord* e = run.editor->types().listed_named("/e");
  REQUIRE(e != nullptr);
  REQUIRE(e->values.size() == 2);
  // A blank comment is none.
  for (std::size_t i = 0; i < e->values.size(); ++i) {
    if (e->values[i].first == "B") CHECK_FALSE(e->value_comments[i].has_value());
    if (e->values[i].first == "C") CHECK(e->value_comments[i] == std::optional<std::string>("third"));
  }
}

TEST_CASE("outside a program only a typedef's typedef settings change, as DataTypeSettingsDB takes them") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "typedef", "path": "/t", "type": "int*"}
{"op": "type_define", "kind": "typedef", "path": "/i", "type": "int"}
{"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}]}
{"op": "type_setting", "type": "/t", "name": "ptr_type", "value": 1}
{"op": "type_setting", "type": "/t", "name": "addr_space_name", "value": " ram "}
{"op": "type_setting", "type": "/t", "name": "offset_mask", "value": 255}
{"op": "type_setting", "type": "/t", "name": "offset_mask"}
{"op": "type_setting", "type": "/t", "name": "format", "value": 2}
{"op": "type_setting", "type": "/i", "name": "ptr_type", "value": 1}
{"op": "type_setting", "type": "/s", "name": "format", "value": 2}
{"op": "type_setting", "type": "/s", "ordinal": 0, "name": "format", "value": 2}
{"op": "type_setting", "type": "/s", "ordinal": 9, "name": "format", "value": 2})");
  // Only the member past the end is refused; the disallowed and locked ones are ignored.
  REQUIRE(run.failed.size() == 1);
  CHECK(run.failed.contains(11));
  const program::DataTypeManager& types = run.editor->types();
  const program::DataTypeRecord* t = types.listed_named("/t");
  REQUIRE(t != nullptr);
  std::map<std::string, std::variant<std::int64_t, std::string>> settings(t->settings.begin(), t->settings.end());
  CHECK(settings.size() == 2);
  CHECK(settings["ptr_type"] == std::variant<std::int64_t, std::string>(std::int64_t{1}));
  // A string setting is trimmed.
  CHECK(settings["addr_space_name"] == std::variant<std::int64_t, std::string>(std::string("ram")));
  const program::DataTypeRecord* i = types.listed_named("/i");
  REQUIRE(i != nullptr);
  CHECK(i->settings.empty());
}

TEST_CASE("a typedef's copy keeps each of its typedef settings as stored, a default one and a string too (copyTypeDefSettings)") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "typedef", "path": "/a/t", "type": "int*"}
{"op": "type_setting", "type": "/a/t", "name": "offset_shift", "value": 0}
{"op": "type_setting", "type": "/a/t", "name": "addr_space_name", "value": "ram"}
{"op": "type_setting", "type": "/a/t", "name": "ptr_type", "value": 0}
{"op": "type_copy", "type": "/a/t", "category": "/b"}
{"op": "category_copy", "path": "/a", "to": "/c"})");
  REQUIRE(run.failed.empty());
  const program::DataTypeManager& types = run.editor->types();
  for (const char* path : {"/b/t", "/c/a/t"}) {
    const program::DataTypeRecord* t = types.listed_named(path);
    REQUIRE(t != nullptr);
    std::map<std::string, std::variant<std::int64_t, std::string>> settings(t->settings.begin(), t->settings.end());
    CHECK(settings.size() == 3);
    CHECK(settings["offset_shift"] == std::variant<std::int64_t, std::string>(std::int64_t{0}));
    CHECK(settings["ptr_type"] == std::variant<std::int64_t, std::string>(std::int64_t{0}));
    CHECK(settings["addr_space_name"] == std::variant<std::int64_t, std::string>(std::string("ram")));
  }
}

TEST_CASE("a packed union makes room for a bit-field as getBitFieldAllocation does") {
  // An 8-byte base past a packing of 2: the least common multiple of its 3 bytes of storage and 2.
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 8, "values": []}
{"op": "type_define", "kind": "union", "path": "/u", "packing": 2, "members": [{"type": "short", "name": "s"}]}
{"op": "type_bitfield_insert", "type": "/u", "ordinal": 1, "base": "/e", "bits": 17, "name": "f"})");
  CHECK(run.failed.empty());
  const program::DataTypeRecord* u = run.editor->types().listed_named("/u");
  REQUIRE(u != nullptr);
  CHECK(run.editor->types().length(u->id) == 6);
  CHECK(u->alignment == 2);
}

TEST_CASE("a type's definition is replaced whole by one of its own kind, as replaceWith does") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "description": "old", "members": [{"type": "int", "name": "a"}]}
{"op": "type_define", "kind": "enum", "path": "/e", "length": 1, "values": [{"name": "A", "value": 1}]}
{"op": "type_define", "kind": "typedef", "path": "/t", "type": "int*"}
{"op": "type_setting", "type": "/t", "name": "ptr_type", "value": 1}
{"op": "type_replace_definition", "type": "/s", "define": {"kind": "struct", "path": "/elsewhere/other", "members": [{"type": "short", "name": "x"}, {"type": "short", "name": "y"}]}}
{"op": "type_replace_definition", "type": "/s", "define": {"kind": "union", "path": "/s", "members": []}}
{"op": "type_replace_definition", "type": "/e", "define": {"kind": "enum", "path": "/e", "length": 2, "values": [{"name": "B", "value": 300}]}}
{"op": "type_replace_definition", "type": "/t", "define": {"kind": "typedef", "path": "/t", "type": "char*"}})");
  // A union isn't a structure's replacement.
  REQUIRE(run.failed.size() == 1);
  CHECK(run.failed.contains(5));
  const program::DataTypeManager& types = run.editor->types();
  // The name and category stay.
  CHECK(types.listed_named("/elsewhere/other") == nullptr);
  const program::DataTypeRecord* s = types.listed_named("/s");
  REQUIRE(s != nullptr);
  REQUIRE(s->components.size() == 2);
  CHECK(s->components[1].name == std::optional<std::string>("y"));
  CHECK(types.length(s->id) == 4);
  const program::DataTypeRecord* e = types.listed_named("/e");
  REQUIRE(e != nullptr);
  CHECK(e->length == 2);
  REQUIRE(e->values.size() == 1);
  CHECK(e->values[0].first == "B");
  const program::DataTypeRecord* t = types.listed_named("/t");
  REQUIRE(t != nullptr);
  CHECK(types.path(t->target) == "/char *");
  // copyTypeDefSettings cleared its settings first.
  CHECK(t->settings.empty());
}

TEST_CASE("a project archive is made, edited and saved in its project file, as DataTypeArchiveDB keeps one") {
  const compat::Profile& profile = compat::newest_profile();
  test::TempDir dir;
  const project::Locator locator{dir.path(), "p"};
  auto created = project::Project::create(locator);
  REQUIRE_MESSAGE(created, (created ? "" : created.error().message));
  std::filesystem::path item;
  {
    auto store = edit::create_project_archive_database(std::nullopt, profile, 1700000000000);
    REQUIRE(store);
    auto file = (*created)->create_database_file("/types", "mine", "Archive");
    REQUIRE_MESSAGE(file, (file ? "" : file.error().message));
    item = file->item.data_dir;
    auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::Project, profile, {}, item);
    REQUIRE(editor);
    auto changes = from_json(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}]})");
    REQUIRE(changes);
    auto applied = apply_to_archive(**editor, *changes);
    REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().message));
    REQUIRE((*editor)->save({}));
  }
  // Read back from the project file: the type, and the metadata the save wrote.
  auto db = db::Database::open(item);
  REQUIRE(db);
  auto types = program::DataTypeManager::open_archive(**db, profile, "mine");
  REQUIRE(types);
  CHECK(types->listed_named("/s") != nullptr);
  std::map<std::string, std::string> metadata;
  const db::TableInfo* table = (*db)->find_table("Metadata");
  REQUIRE(table != nullptr);
  REQUIRE((*db)->scan(*table, [&](const db::Record& r) {
    metadata[r.values[0].bytes] = r.values[1].bytes;
    return true;
  }));
  CHECK(metadata["Data Type Archive Name"] == "mine");
  CHECK(metadata["# of Data Types"] == "2");  // the structure and its int
  CHECK(metadata["# of Data Type Categories"] == "1");
}

TEST_CASE("the Data Types panel's paste as ops: copies, moves a handler settles, and category copies") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/a/gone", "members": [{"name": "c", "type": "char[7]"}]}
{"op": "type_define", "kind": "struct", "path": "/a/holder", "members": [{"name": "g", "type": "/a/gone"}, {"name": "i", "type": "int"}]}
{"op": "type_delete", "type": "/a/gone"}
{"op": "type_copy", "type": "/a/holder", "category": "/b"}
{"op": "type_copy", "type": "/a/holder", "category": "/a"}
{"op": "type_copy", "type": "/a/Copy_1_of_holder", "category": "/a"}
{"op": "type_define", "kind": "struct", "path": "/c/item", "members": [{"type": "int"}]}
{"op": "type_define", "kind": "struct", "path": "/d/item", "members": [{"type": "char"}]}
{"op": "type_define", "kind": "struct", "path": "/c/item.conflict", "members": [{"type": "short"}]}
{"op": "type_move", "type": "/c/item", "category": "/d", "handler": "default"}
{"op": "category_copy", "path": "/b", "to": "/e"}
{"op": "category_copy", "path": "/b", "to": "/b"}
)");
  CHECK(run.failed.size() == 1);
  CHECK(run.failed.contains(11));  // not into itself
  const program::DataTypeManager& types = run.editor->types();
  // A member whose type was deleted keeps its length in a copy: BadDataType is Dynamic.
  const program::DataTypeRecord* copied = types.listed_named("/b/holder");
  REQUIRE(copied != nullptr);
  CHECK(member(*copied, "g").length == 7);
  CHECK(member(*copied, "i").offset == 7);
  // Copied into its own category: Copy_1_of_, then Copy_2_of_ for a copy of the copy.
  CHECK(types.listed_named("/a/Copy_1_of_holder") != nullptr);
  CHECK(types.listed_named("/a/Copy_2_of_holder") != nullptr);
  // Moved where its name is taken, and where the name .conflict is taken where it was: renamed in
  // the new place alone (setNameAndCategory).
  CHECK(types.listed_named("/d/item.conflict") != nullptr);
  CHECK(types.listed_named("/c/item.conflict") != nullptr);
  CHECK(types.listed_named("/c/item") == nullptr);
  // A category copied with what's in it.
  CHECK(types.listed_named("/e/b/holder") != nullptr);
}

namespace {

/// A new file archive with `changes` applied, `copy`'s program the source a function_capture
/// names by its name.
std::unique_ptr<edit::Editor> captured_into_archive(const Copy& copy, const std::string& changes) {
  const compat::Profile& profile = copy.program->profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  auto parsed = from_json(changes);
  REQUIRE(parsed);
  ApplyOptions options;
  options.program_sources = [&](const std::string& name) -> listing::ListingModel* { return name == copy.program->name() ? copy.model.get() : nullptr; };
  auto applied = apply_to_archive(**editor, *parsed, options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().message));
  return std::move(*editor);
}

const program::TypeParameter& parameter(const program::DataTypeRecord& t, std::string_view name) {
  const auto it = std::ranges::find_if(t.params, [&](const program::TypeParameter& p) { return p.name == std::optional<std::string>(name); });
  REQUIRE(it != t.params.end());
  return *it;
}

}  // namespace

TEST_CASE("Capture Function Data Types as an op: each function's formal signature, as CaptureFunctionDataTypesCmd makes it") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  auto archive = captured_into_archive(copy, R"({"op": "function_capture", "from": "hello"}
{"op": "function_capture", "from": "hello", "category": "/mine", "ranges": [{"address": ")" + copy.model->functions().entries().rbegin()->first.str() + R"("}]}
)");
  const program::DataTypeManager& types = archive->types();
  // An archive takes a convention it doesn't know, as createFunctionDefinition stores any name.
  const program::DataTypeRecord* start = types.listed_named("/_CAPTURED_FROM_hello/_start");
  REQUIRE(start != nullptr);
  CHECK(types.calling_convention_name(start->calling_convention) == "processEntry");
  // Parameters keep their names and comments; a pointer's length is the default data
  // organization's, the clone(null) a ParameterDefinitionImpl measures.
  const program::DataTypeRecord* main = types.listed_named("/_CAPTURED_FROM_hello/main");
  REQUIRE(main != nullptr);
  CHECK(parameter(*main, "argc").comment == std::optional<std::string>("DW_OP_reg5(RDI)"));
  CHECK(parameter(*main, "argv").length == 4);
  // With ranges, only the functions whose entries are in them; in the category given.
  std::size_t mine = 0;
  for (const program::DataTypeRecord* t : types.listed()) {
    if (types.category_path(t->category) == "/mine") ++mine;
  }
  CHECK(mine == 1);
}

TEST_CASE("a captured pointer is a clone of the stored one: in its target's category, which a stored target keeps") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O0g/cpp_templates_stl")) return;
  auto archive = captured_into_archive(copy, R"({"op": "function_capture", "from": "cpp_templates_stl"})");
  const program::DataTypeManager& types = archive->types();
  // The program's `_Rb_tree_node_base * *` points to the `_Rb_tree_node_base *` DWARF left in
  // _UNCATEGORIZED_: the clone goes there, and the stored pointer it holds stays there too.
  const program::DataTypeRecord* outer = types.listed_named("/DWARF/_UNCATEGORIZED_/std/_Rb_tree_node_base * *");
  REQUIRE(outer != nullptr);
  CHECK(types.type_category(outer->target) == "/DWARF/_UNCATEGORIZED_/std");
}

TEST_CASE("Apply Function Data Types as an op: definitions applied to the functions of their names, as the user") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  const auto& install = test::real_ghidra();
  const std::filesystem::path clib = install->root / "Ghidra/Features/Base/data/typeinfo/generic/generic_clib_64.gdt";
  REQUIRE(std::filesystem::exists(clib));
  const auto external_puts = [&]() -> const program::Function* {
    for (const auto& [at, f] : copy.model->functions().external_entries()) {
      if (f->symbol != nullptr && copy.model->symbols().name(*f->symbol) == "puts") return f;
    }
    return nullptr;
  };
  REQUIRE(external_puts() != nullptr);
  CHECK(copy.model->functions().signature_source(*external_puts()) != copy.editor->user_source());
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ChangeSet none;
  none.items.push_back(item("apply_function_types", {{"from", Value::list({Value::object({{"archive", text(clib.string())}, {"category", text("/stdlib.h")}})})}}));
  REQUIRE(apply(target, none));
  // puts isn't in /stdlib.h.
  CHECK(copy.model->functions().signature_source(*external_puts()) != copy.editor->user_source());
  ChangeSet cs;
  cs.items.push_back(item("apply_function_types", {{"from", Value::list({Value::object({{"archive", text(clib.string())}, {"category", text("/stdio.h")}})})}}));
  auto applied = apply(target, cs);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().message));
  // Applied again over what analysis applied, as the user, though it's the same.
  CHECK(copy.model->functions().signature_source(*external_puts()) == copy.editor->user_source());
  ChangeSet missing;
  missing.items.push_back(item("apply_function_types", {{"from", Value::list({Value::object({{"archive", text(clib.string())}, {"category", text("/no/such")}})})}}));
  CHECK_FALSE(apply(target, missing));
}

TEST_CASE("a type dropped on the listing as ops: data over a selection (CreateDataBackgroundCmd), an archive's type cloned in") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  const auto& install = test::real_ghidra();
  const std::string clib = (install->root / "Ghidra/Features/Base/data/typeinfo/generic/generic_clib_64.gdt").string();
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  const auto data_type = [&](const std::string& at) { return copy.model->data_type_at(*parse_address(*copy.program, at)); };
  ChangeSet fill;
  fill.items.push_back(item("create_data_over", {{"ranges", Value::list({Value::object({{"address", text("00100000")}, {"end", text("0010000e")}})})}, {"type", text("word")}}));
  auto made = apply(target, fill);
  REQUIRE_MESSAGE(made, (made ? "" : made.error().message));
  // A word made at each step of fifteen bytes, the last past the range's end: a fixed type's own
  // length is what listing.createData takes, and clearing the range took the whole header.
  CHECK(data_type("0010000c") == std::optional<std::string>("word"));
  CHECK(data_type("0010000e") == std::optional<std::string>("word"));
  // From an archive, cloned in and resolved in the same step.
  ChangeSet from;
  from.items.push_back(item("create_data", {{"address", text("00100010")}, {"type", text("/stdint.h/uint32_t")}, {"from", text(clib)}}));
  auto taken = apply(target, from);
  REQUIRE_MESSAGE(taken, (taken ? "" : taken.error().message));
  CHECK(data_type("00100010") == std::optional<std::string>("uint32_t"));
  // Not over an instruction.
  std::string code;
  for (const auto& [at, f] : copy.model->functions().entries()) {
    if (copy.model->is_instruction(at)) code = at.str();
  }
  REQUIRE_FALSE(code.empty());
  ChangeSet over_code;
  over_code.items.push_back(item("create_data_over", {{"ranges", Value::list({Value::object({{"address", text(code)}})})}, {"type", text("byte")}}));
  auto refused = apply(target, over_code);
  REQUIRE_FALSE(refused);
  CHECK(refused.error().message.find("contains instructions") != std::string::npos);
}

TEST_CASE("an archive's architecture is set and cleared, its composites laid out again under the new organization") {
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.language_info = [](const std::string& id) -> std::optional<LanguageInfo> {
    if (id == "x86:LE:64:default") return LanguageInfo{"4.6", "x86", 64};
    if (id == "x86:LE:32:default") return LanguageInfo{"4.6", "x86", 32};
    if (id == "AARCH64:LE:64:v8A") return LanguageInfo{"1.8", "AARCH64", 64};
    return std::nullopt;
  };
  const auto run = [&](const std::string& lines) {
    auto changes = from_json(lines);
    REQUIRE(changes);
    return apply_to_archive(**editor, *changes, options);
  };
  REQUIRE(run(R"({"op": "type_define", "kind": "struct", "path": "/packed", "packing": 0, "members": [{"name": "c", "type": "char"}, {"name": "p", "type": "int *"}, {"name": "l", "type": "long"}]}
{"op": "type_define", "kind": "union", "path": "/u", "members": [{"name": "p", "type": "int *"}, {"name": "c", "type": "char"}]}
{"op": "type_define", "kind": "struct", "path": "/tail", "members": [{"name": "c", "type": "char"}, {"name": "p", "type": "int *"}]}
{"op": "type_define", "kind": "struct", "path": "/inner", "packing": 0, "members": [{"name": "p", "type": "int *"}, {"name": "c", "type": "char"}]}
{"op": "type_define", "kind": "typedef", "path": "/inner_t", "type": "/inner"}
{"op": "type_define", "kind": "struct", "path": "/outer", "packing": 0, "members": [{"name": "c", "type": "char"}, {"name": "i", "type": "/inner_t"}, {"name": "a", "type": "/inner[2]"}]})"));
  const auto length = [&](const std::string& path) {
    const program::DataTypeRecord* t = (*editor)->types().listed_named(path);
    REQUIRE(t != nullptr);
    return (*editor)->types().length(t->id);
  };
  // The default organization: 4-byte pointers and longs.
  CHECK(length("/packed") == 12);
  CHECK(length("/u") == 4);
  CHECK(length("/tail") == 5);
  CHECK(length("/outer") == 28);
  const std::int64_t tail_time = (*editor)->types().listed_named("/tail")->last_change;
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  REQUIRE(run(R"({"op": "archive_architecture", "language": "x86:LE:64:default", "compiler": "gcc"})"));
  // fixupComponents: a member grown, shiftOffsets updates the record with its time.
  CHECK((*editor)->types().listed_named("/tail")->last_change != tail_time);
  CHECK((*editor)->types().architecture() == std::optional(std::pair<std::string, std::string>{"x86:LE:64:default", "gcc"}));
  CHECK(length("/packed") == 24);
  CHECK(length("/u") == 8);
  CHECK(length("/tail") == 9);  // the last member grows the structure (consumeBytesAfter)
  // A composite held through a typedef or an array is measured as it now is (seed 9).
  CHECK(length("/outer") == 56);
  // TRANSLATE to another processor is refused, as ProgramArchitectureTranslator refuses it; CLEAR
  // goes ahead.
  auto other = run(R"({"op": "archive_architecture", "language": "AARCH64:LE:64:v8A", "compiler": "default"})");
  REQUIRE_FALSE(other);
  CHECK(other.error().message.find("Architecture processors differ") != std::string::npos);
  auto smaller = run(R"({"op": "archive_architecture", "language": "x86:LE:32:default", "compiler": "gcc"})");
  REQUIRE_FALSE(smaller);
  CHECK(smaller.error().message.find("larger default address space") != std::string::npos);
  REQUIRE(run(R"({"op": "archive_architecture", "language": "AARCH64:LE:64:v8A", "compiler": "default", "update": "clear"})"));
  CHECK((*editor)->types().architecture() == std::optional(std::pair<std::string, std::string>{"AARCH64:LE:64:v8A", "default"}));
  // Cleared: the default organization again.
  REQUIRE(run(R"({"op": "archive_architecture"})"));
  CHECK_FALSE((*editor)->types().architecture());
  CHECK(length("/packed") == 12);
  CHECK(length("/u") == 4);
  CHECK(length("/tail") == 9);  // a member that shrinks gives its bytes back as undefined
  CHECK(length("/outer") == 28);
  // Undo takes the step back.
  REQUIRE((*editor)->undo());
  CHECK(length("/packed") == 24);
}

namespace {

/// A structure editor's session on `path` of an archive made from `lines`.
struct Editing {
  ArchiveRun archive;
  std::unique_ptr<TypeSession> session;
};

Editing editing(const std::string& lines, const std::string& path) {
  Editing out{archive_with(lines), nullptr};
  REQUIRE(out.archive.failed.empty());
  const program::DataTypeRecord* t = out.archive.editor->types().listed_named(path);
  REQUIRE(t != nullptr);
  auto s = TypeSession::open(*out.archive.editor, t->id);
  REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
  out.session = std::move(*s);
  return out;
}

/// What a session shows, a row a line: offset, length, type and name.
std::string shown(TypeSession& s) {
  std::string out;
  for (const EditorRow& r : s.rows()) {
    if (r.blank) continue;
    out += std::to_string(r.offset) + ":" + std::to_string(r.length) + ":" + r.type_name + ":" + r.name.value_or("") + "\n";
  }
  return out;
}

/// Apply's item applied to the archive: what it made there, a row a line.
std::string applied(Editing& e) {
  ChangeSet cs;
  cs.items.push_back(e.session->apply_item());
  auto r = apply_to_archive(*e.archive.editor, cs);
  REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  const std::string path = e.session->path();
  const program::DataTypeRecord* t = e.archive.editor->types().listed_named(path);
  REQUIRE(t != nullptr);
  auto again = TypeSession::open(*e.archive.editor, t->id);
  REQUIRE(again);
  return shown(**again);
}

}  // namespace

TEST_CASE("a structure editor's rows are its members and undefined bytes, and Apply puts the copy back") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/s", "length": 0, "members": [{"type": "int", "name": "a"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "char", "name": "c"}]})" "\n",
                      "/s");
  TypeSession& s = *e.session;
  CHECK(shown(s) == "0:4:int:a\n4:1:undefined:\n5:1:undefined:\n6:1:char:c\n");
  CHECK_FALSE(s.has_changes());
  // An undefined byte replaced takes the undefined bytes after it it needs (StructureDB.replace).
  auto sel = s.set_type(1, "short");
  REQUIRE_MESSAGE(sel, (sel ? "" : sel.error().message));
  CHECK(shown(s) == "0:4:int:a\n4:2:short:\n6:1:char:c\n");
  CHECK(s.has_changes());
  // Too long for the room before the next member: typed, the cell editor's check; dropped,
  // checkForReplace's.
  auto too = s.set_type(1, "int");
  REQUIRE_FALSE(too);
  CHECK(too.error().message == "int doesn't fit within 2 bytes, need 4 bytes");
  auto dropped = s.add(RowSelection::row(1), 1, "int");
  REQUIRE_FALSE(dropped);
  CHECK(dropped.error().message == "4 byte replacement at 0x4 requires 2 additional undefined bytes.");
  // Names: trimmed, spaces to underscores, the default name is none.
  REQUIRE(s.set_field_name(1, " two words "));
  CHECK(s.rows()[1].name == std::optional<std::string>("two_words"));
  REQUIRE(s.set_field_name(1, s.rows()[1].default_name));
  CHECK_FALSE(s.rows()[1].name);
  REQUIRE(s.set_field_name(1, "b"));
  // Undo goes back a step at a time; redo comes forward.
  REQUIRE(s.undo());
  CHECK_FALSE(s.rows()[1].name);
  REQUIRE(s.redo());
  CHECK(s.rows()[1].name == std::optional<std::string>("b"));
  CHECK(applied(e) == "0:4:int:a\n4:2:short:b\n6:1:char:c\n");
}

TEST_CASE("a structure editor inserts, duplicates, clears, moves and deletes as Ghidra's does") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "short", "name": "a"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "char", "name": "c"}]})" "\n",
                      "/s");
  TypeSession& s = *e.session;
  // Duplicate takes the undefined bytes after it; the copies have no name.
  auto dup = s.duplicate(0, 2);
  REQUIRE_MESSAGE(dup, (dup ? "" : dup.error().message));
  CHECK(shown(s) == "0:2:short:a\n2:2:short:\n4:2:short:\n6:1:char:c\n");
  CHECK(dup->first() == 2);
  // An undefined byte inserted before the second row moves the rest along.
  REQUIRE(s.insert_undefined(RowSelection::row(1)));
  CHECK(shown(s) == "0:2:short:a\n2:1:undefined:\n3:2:short:\n5:2:short:\n7:1:char:c\n");
  // Clear makes a member undefined bytes, moving nothing.
  auto cleared = s.clear(RowSelection::row(2));
  REQUIRE(cleared);
  CHECK(shown(s) == "0:2:short:a\n2:1:undefined:\n3:1:undefined:\n4:1:undefined:\n5:2:short:\n7:1:char:c\n");
  CHECK(cleared->ranges == std::vector<std::pair<int, int>>{{2, 4}});
  // Move Up swaps the block with the row above it.
  auto up = s.move_up(RowSelection::row(5));
  REQUIRE_MESSAGE(up, (up ? "" : up.error().message));
  CHECK(shown(s) == "0:2:short:a\n2:1:undefined:\n3:1:undefined:\n4:1:undefined:\n5:1:char:c\n6:2:short:\n");
  // Delete takes the member and its bytes.
  REQUIRE(s.remove(RowSelection::span(1, 4)));
  CHECK(shown(s) == "0:2:short:a\n2:1:char:c\n3:2:short:\n");
  CHECK(applied(e) == "0:2:short:a\n2:1:char:c\n3:2:short:\n");
}

TEST_CASE("a structure editor makes arrays, pointers and structures, and unpacks them") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}]})" "\n",
                      "/s");
  TypeSession& s = *e.session;
  // An array of the first member's type over the room it has, its name kept.
  auto arr = s.create_array(RowSelection::row(0), 3);
  REQUIRE_MESSAGE(arr, (arr ? "" : arr.error().message));
  CHECK(shown(s) == "0:12:int[3]:a\n");
  // Unpacked: its elements, the first taking its name.
  auto un = s.unpackage(0);
  REQUIRE_MESSAGE(un, (un ? "" : un.error().message));
  CHECK(shown(s) == "0:4:int:a\n4:4:int:\n8:4:int:\n");
  // Create Pointer makes a plain pointer of a member that isn't one, and stacks one that is.
  REQUIRE(s.create_pointer(RowSelection::row(1)));
  CHECK(s.rows()[1].type_name == "pointer");
  REQUIRE(s.add(RowSelection::row(1), 1, "char"));
  CHECK(s.rows()[1].type_name == "char *");
  // A structure of the last two, made in the copy and applied with it.
  auto made = s.create_structure(RowSelection::span(1, 3), "inner");
  REQUIRE_MESSAGE(made, (made ? "" : made.error().message));
  CHECK(shown(s) == "0:4:int:a\n4:8:inner:\n");
  CHECK(e.archive.editor->types().listed_named("/inner") == nullptr);
  CHECK(applied(e) == "0:4:int:a\n4:8:inner:\n");
  const program::DataTypeRecord* inner = e.archive.editor->types().listed_named("/inner");
  REQUIRE(inner != nullptr);
  CHECK(inner->length == 8);
}

namespace {

/// The archive's types named .conflict, a name a line.
std::string conflicts(ArchiveRun& a) {
  std::string out;
  for (const program::DataTypeRecord& t : a.editor->types().all()) {
    if (t.name.find(".conflict") != std::string::npos) out += t.name + "\n";
  }
  return out;
}

/// A type's members as shown() shows a session's, read from the archive.
std::string members_of(ArchiveRun& a, const std::string& path) {
  const program::DataTypeRecord* t = a.editor->types().listed_named(path);
  REQUIRE(t != nullptr);
  auto s = TypeSession::open(*a.editor, t->id);
  REQUIRE(s);
  return shown(**s);
}

}  // namespace

TEST_CASE("a bit-field whose bit offset reaches past its base's bytes keeps it when an editor applies its structure (getMinimumStorageSize)") {
  Editing e = editing(R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 1, "values": [{"name": "D", "value": 30}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "dword", "name": "a"}, {"type": "char"}]})" "\n"
                      R"({"op": "type_bitfield_insert", "type": "/s", "base": "/e", "bits": 12, "ordinal": 1, "byte_width": 3, "bit_offset": 2})" "\n",
                      "/s");
  const auto bit_offset = [&](const program::DataTypeManager& types) {
    const program::DataTypeRecord* s = types.listed_named("/s");
    REQUIRE(s != nullptr);
    for (const program::TypeComponent& c : s->components) {
      if (const auto bits = types.bitfield(c.type)) return bits->bit_offset;
    }
    return -1;
  };
  REQUIRE(bit_offset(e.archive.editor->types()) == 2);
  REQUIRE(e.session->set_field_name(0, "renamed"));
  (void)applied(e);
  CHECK(bit_offset(e.archive.editor->types()) == 2);
}

TEST_CASE("a structure held in place is edited there and applied first, as its own editor would, its pointer back kept") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/outer", "members": []})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/inner", "members": [{"type": "int", "name": "x"}, {"type": "/outer *", "name": "back"}]})" "\n"
                      R"({"op": "type_member_add", "type": "/outer", "member": "/inner", "name": "in"})" "\n"
                      R"({"op": "type_member_add", "type": "/outer", "member": "int", "name": "y"})" "\n",
                      "/outer");
  TypeSession& s = *e.session;
  const std::optional<std::int64_t> inner = s.nested_of(s.rows()[0].type);
  REQUIRE(inner);
  CHECK_FALSE(s.nested_of(s.rows()[1].type));
  CHECK_FALSE(s.has_changes());
  // In focus, its rows and actions are the nested structure's.
  s.set_focus(inner);
  CHECK(s.name() == "inner");
  REQUIRE(s.set_field_name(0, "renamed"));
  s.set_focus(std::nullopt);
  CHECK(s.name() == "outer");
  CHECK(s.has_changes());
  REQUIRE(s.changed_nested().size() == 1);
  CHECK(s.changed_nested().front().first == *inner);
  // Undone, there's nothing to apply.
  REQUIRE(s.undo());
  CHECK_FALSE(s.has_changes());
  REQUIRE(s.redo());
  // The edited type changed too: Apply applies the nested one first, its pointer back to the
  // archive's outer, not to a copy of it made .conflict.
  REQUIRE(s.set_field_name(1, "z"));
  const std::string inner_text = [&] {
    s.set_focus(inner);
    std::string out = shown(s);
    s.set_focus(std::nullopt);
    return out;
  }();
  CHECK(applied(e) == shown(s));
  CHECK(conflicts(e.archive).empty());
  CHECK(members_of(e.archive, "/inner") == inner_text);
  CHECK(members_of(e.archive, "/inner").starts_with("0:4:int:renamed\n"));
}

TEST_CASE("a structure edited by its path, then held through a pointer of a type brought in later, is applied") {
  Editing e = editing(R"({"op": "type_define", "kind": "union", "path": "/misc/header_2", "members": [{"type": "char", "name": "a"}, {"type": "short", "name": "b"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/gamma_5", "members": [{"type": "/misc/header_2*", "name": "p"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/misc/alpha_6", "members": [{"type": "int", "name": "x"}, {"type": "int", "name": "y"}]})" "\n",
                      "/misc/alpha_6");
  TypeSession& s = *e.session;
  REQUIRE(s.edit("Edit", {item("type_member_delete", {{"type", text("/misc/header_2")}, {"ordinals", Value::list({Value::integer(1)})}})}));
  REQUIRE(s.edit("Replace", {item("type_member_replace", {{"type", text("/misc/alpha_6")}, {"member", text("/gamma_5")}, {"name", text("r65")}, {"offset", Value::integer(4)}})}));
  // gamma_5, brought in by the second edit, points to header_2, edited by the first.
  CHECK(s.changed_nested().size() == 1);
  (void)applied(e);
  CHECK(members_of(e.archive, "/misc/header_2") == "0:1:char:a\n");
}

TEST_CASE("a structure edited in place and changed elsewhere since has the edits replayed on it, not made .conflict (Keep Mine)") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/inner", "members": [{"type": "int", "name": "x"}, {"type": "int", "name": "w"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/outer", "members": [{"type": "/inner", "name": "in"}, {"type": "int", "name": "y"}]})" "\n",
                      "/outer");
  TypeSession& s = *e.session;
  const std::optional<std::int64_t> inner = s.nested_of(s.rows()[0].type);
  REQUIRE(inner);
  s.set_focus(inner);
  REQUIRE(s.set_field_name(0, "mine"));
  s.set_focus(std::nullopt);
  // Changed in the archive afterwards: newer than the copy's.
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  REQUIRE(apply_more(e.archive, R"({"op": "type_member_edit", "type": "/inner", "ordinal": 1, "name": "theirs"})" "\n"));
  CHECK(members_of(e.archive, "/inner") == "0:4:int:x\n4:4:int:theirs\n");
  // Apply replays the edits on the type as it is now.
  CHECK(applied(e) == "0:8:inner:in\n8:4:int:y\n");
  CHECK(members_of(e.archive, "/inner") == "0:4:int:mine\n4:4:int:theirs\n");
  CHECK(conflicts(e.archive).empty());
}

TEST_CASE("a structure held in place that grows is applied before the one holding it, which takes it as the copy laid it out") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/inner", "members": [{"type": "int", "name": "x"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/outer", "members": [{"type": "/inner", "name": "in"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "char", "name": "c"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/elsewhere", "members": [{"type": "/inner", "name": "i"}]})" "\n",
                      "/outer");
  TypeSession& s = *e.session;
  const std::optional<std::int64_t> inner = s.nested_of(s.rows()[0].type);
  REQUIRE(inner);
  s.set_focus(inner);
  // Its blank row takes a new member: it grows into the undefined bytes after it.
  auto grown = s.set_type(1, "short");
  REQUIRE_MESSAGE(grown, (grown ? "" : grown.error().message));
  s.set_focus(std::nullopt);
  const std::string outer_now = shown(s);
  CHECK(outer_now.starts_with("0:6:inner:in\n"));
  CHECK(applied(e) == outer_now);
  CHECK(members_of(e.archive, "/inner") == "0:4:int:x\n4:2:short:\n");
  // What else held it has it as it is now.
  CHECK(members_of(e.archive, "/elsewhere") == "0:6:inner:i\n");
  CHECK(conflicts(e.archive).empty());
}

TEST_CASE("Make a Private Copy Here copies a shared structure for one field, named for its holder and the field") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/pt", "members": [{"type": "int", "name": "x"}, {"type": "int", "name": "y", "comment": "down"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/rect", "members": [{"type": "/pt", "name": "a"}, {"type": "/pt[2]", "name": "b"}, {"type": "/pt"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/rect_a", "members": [{"type": "char"}]})" "\n",
                      "/rect");
  TypeSession& s = *e.session;
  auto copied = s.private_copy(0);
  REQUIRE_MESSAGE(copied, (copied ? "" : copied.error().message));
  // rect_a is taken in the archive: the next number.
  CHECK(s.rows()[0].type_name == "rect_a_1");
  CHECK(s.rows()[0].name == std::optional<std::string>("a"));
  // An array's element is copied, the array keeping its count; a field of no name by its default.
  REQUIRE(s.private_copy(1));
  CHECK(s.rows()[1].type_name == "rect_b[2]");
  REQUIRE(s.private_copy(2));
  CHECK(s.rows()[2].type_name == "rect_field2_0x18");
  auto none = s.private_copy(3);
  REQUIRE_FALSE(none);
  CHECK(applied(e) == "0:8:rect_a_1:a\n8:16:rect_b[2]:b\n24:8:rect_field2_0x18:\n");
  CHECK(members_of(e.archive, "/rect_b") == "0:4:int:x\n4:4:int:y\n");
  CHECK(members_of(e.archive, "/pt") == "0:4:int:x\n4:4:int:y\n");
  const program::DataTypeRecord* b = e.archive.editor->types().listed_named("/rect_b");
  REQUIRE(b != nullptr);
  CHECK(std::ranges::any_of(b->components, [](const program::TypeComponent& c) { return c.comment == std::optional<std::string>("down"); }));
}

TEST_CASE("Split into a Union of Variants puts a union of the fields and an empty layout of their size where they were") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}, {"type": "short", "name": "b"}, {"type": "short", "name": "c"}, {"type": "int", "name": "d"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/s_b_v1", "members": []})" "\n",
                      "/s");
  TypeSession& s = *e.session;
  auto split = s.split_union(RowSelection::span(1, 3));
  REQUIRE_MESSAGE(split, (split ? "" : split.error().message));
  // s_b_v1 is taken: the three numbered together.
  CHECK(shown(s) == "0:4:int:a\n4:4:s_b_1_u:\n8:4:int:d\n");
  CHECK(s.undo_name() == "Split into Union of Variants");
  CHECK(applied(e) == "0:4:int:a\n4:4:s_b_1_u:\n8:4:int:d\n");
  CHECK(members_of(e.archive, "/s_b_1_v0") == "0:2:short:b\n2:2:short:c\n");
  CHECK(members_of(e.archive, "/s_b_1_v1") == "0:1:undefined:\n1:1:undefined:\n2:1:undefined:\n3:1:undefined:\n");
  const program::DataTypeRecord* u = e.archive.editor->types().listed_named("/s_b_1_u");
  REQUIRE(u != nullptr);
  CHECK(u->is_union);
  CHECK(u->components.size() == 2);
  // In a union, nothing to split.
  Editing f = editing(R"({"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "int", "name": "a"}]})" "\n", "/u");
  CHECK_FALSE(f.session->split_union(RowSelection::row(0)));
}

TEST_CASE("a new structure is made only when its editor applies, and a union's member replaced keeps its name") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "int", "name": "i", "comment": "the int"}, {"type": "char", "name": "c"}]})" "\n");
  auto fresh = TypeSession::open_new(*a.editor, false, {"made"}, "struct");
  REQUIRE(fresh);
  TypeSession& n = **fresh;
  CHECK(n.has_changes());
  REQUIRE(n.set_type(0, "int"));
  REQUIRE(n.set_type(1, "char"));
  CHECK(a.editor->types().listed_named("/made/struct") == nullptr);
  ChangeSet cs;
  cs.items.push_back(n.apply_item());
  REQUIRE(apply_to_archive(*a.editor, cs));
  const program::DataTypeRecord* made = a.editor->types().listed_named("/made/struct");
  REQUIRE(made != nullptr);
  CHECK(made->length == 5);
  // UnionEditorModel.replace: delete and insert at its ordinal, its name and comment kept.
  auto u = TypeSession::open(*a.editor, a.editor->types().listed_named("/u")->id);
  REQUIRE(u);
  REQUIRE((*u)->set_type(0, "short"));
  const EditorRow r = (*u)->rows()[0];
  CHECK(r.type_name == "short");
  CHECK(r.name == std::optional<std::string>("i"));
  CHECK(r.comment == std::optional<std::string>("the int"));
}

TEST_CASE("a packed union edited in place keeps its members' stored lengths, as UnionDB.repack does") {
  // Found by the type edit check (seed 3): after Clear Architecture, which no fixup follows here
  // (the stored organization was the one cleared to), a pointer member keeps the 8 bytes the
  // 64-bit organization gave it; adding a member doesn't measure it again.
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.language_info = [](const std::string& id) -> std::optional<LanguageInfo> {
    if (id == "x86:LE:64:default") return LanguageInfo{"4.6", "x86", 64};
    return std::nullopt;
  };
  auto changes = from_json(R"({"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "short*", "name": "p"}, {"type": "ushort", "name": "s"}]}
{"op": "archive_architecture", "language": "x86:LE:64:default", "compiler": "gcc"}
{"op": "type_packing", "type": "/u", "packing": 4}
{"op": "archive_architecture"}
{"op": "type_member_add", "type": "/u", "member": "double", "name": "d"})");
  REQUIRE(changes);
  REQUIRE(apply_to_archive(**editor, *changes, options));
  const program::DataTypeRecord* u = (*editor)->types().listed_named("/u");
  REQUIRE(u != nullptr);
  CHECK(member(*u, "p").length == 8);
}

TEST_CASE("a category that isn't there isn't copied") {
  ArchiveRun a = archive_with(R"({"op": "category_copy", "path": "/ip", "to": "/new/place", "handler": "keep"})" "\n");
  REQUIRE(a.failed.size() == 1);
  CHECK(a.failed.at(0) == "no category /ip");
  CHECK_FALSE(std::ranges::contains(a.editor->types().category_paths(), std::string("/new/place/ip")));
}

TEST_CASE("an editor's edits replay on a fresh copy, each seeing what the one before left") {
  // Found by the type edit check (seed 201): a member renamed after a delete in the same Apply.
  ArchiveRun a = archive_with(
      R"({"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "int", "name": "a"}, {"type": "short", "name": "b"}, {"type": "char", "name": "c"}]}
{"op": "type_edit", "type": "/u", "edits": [{"op": "type_member_delete", "type": "/u", "ordinals": [0]}, {"op": "type_member_edit", "type": "/u", "ordinal": 0, "name": "e8"}]})" "\n");
  REQUIRE(a.failed.empty());
  const program::DataTypeRecord* u = a.editor->types().listed_named("/u");
  REQUIRE(u != nullptr);
  REQUIRE(u->components.size() == 2);
  CHECK(member(*u, "e8").length == 2);
  // In one step, as seed 201 had them: each reads the members as the one before left them, not as
  // last committed.
  auto both = from_json(R"({"op": "type_define", "kind": "union", "path": "/w", "members": [{"type": "int", "name": "m0"}, {"type": "short", "name": "m1"}, {"type": "char", "name": "m2"}, {"type": "int", "name": "m3"}, {"type": "short", "name": "m4"}, {"type": "char", "name": "m5"}, {"type": "int", "name": "m6"}, {"type": "short", "name": "m7"}]})");
  REQUIRE(both);
  REQUIRE(apply_to_archive(*a.editor, *both));
  auto steps = from_json(R"({"op": "type_member_edit", "type": "/w", "ordinal": 4, "name": "x4"}
{"op": "type_member_delete", "type": "/w", "ordinals": [2, 4, 7]}
{"op": "type_member_edit", "type": "/w", "ordinal": 1, "name": "e8"})");
  REQUIRE(steps);
  REQUIRE(apply_to_archive(*a.editor, *steps));
  const program::DataTypeRecord* after = a.editor->types().listed_named("/w");
  REQUIRE(after != nullptr);
  REQUIRE(after->components.size() == 5);
  CHECK(member(*after, "e8").length == 2);
  CHECK(member(*after, "m0").length == 4);
}

TEST_CASE("a member with no room before the next takes its type's length when the type changes size, as StructureDB does") {
  // Found by the type edit check (seed 4, reduced): StructureDB.dataTypeSizeChanged with no room
  // after a member (the next at its offset) asks getPreferredComponentLength for none, which gives
  // the type's own length; the member kept the length it had.
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/slot", "description": "", "packing": 4, "members": [{"type": "uchar[3]", "name": "b1"}, {"type": "char", "bits": 4}]}
{"op": "type_define", "kind": "struct", "path": "/net/ip/beta_6", "members": [{"type": "/slot*"}]}
{"op": "type_define", "kind": "union", "path": "/net/ip/alpha_5", "members": [{"type": "/net/ip/beta_6", "name": "b3"}, {"type": "uchar*", "name": "count8"}, {"type": "word*", "name": "a6"}, {"type": "double", "name": "data9"}]}
{"op": "type_define", "kind": "union", "path": "/net/ip/beta_4", "description": "made by edit-check", "members": [{"type": "ushort", "name": "flags0", "comment": "field comment"}, {"type": "byte", "comment": "field comment"}, {"type": "/slot", "name": "len9"}, {"type": "/net/ip/alpha_5*", "name": "b4"}]}
{"op": "type_define", "kind": "struct", "path": "/misc/node_3", "description": "", "members": [{"type": "byte", "comment": "field comment"}, {"type": "qword[3]", "name": "len7"}, {"type": "short*", "name": "count8"}, {"type": "double*"}]}
{"op": "type_define", "kind": "struct", "path": "/misc/entry_6", "packing": 0, "members": []}
{"op": "type_define", "kind": "struct", "path": "/fs/delta_1", "members": [{"type": "long"}, {"type": "/misc/node_3*", "name": "data6"}, {"type": "dword", "name": "a6"}, {"type": "/net/ip/beta_4", "name": "data7"}, {"type": "ushort", "name": "count9"}, {"type": "int*", "name": "len8", "comment": "field comment"}]}
{"op": "type_define", "kind": "struct", "path": "/misc/item", "members": [{"type": "/misc/entry_6", "name": "flags2"}, {"type": "dword", "name": "a9"}, {"type": "qword*", "name": "flags8"}, {"type": "uint", "name": "flags2"}]}
{"op": "type_define", "kind": "struct", "path": "/net/item", "packing": 0, "members": [{"type": "undefined4[3]", "name": "a9"}, {"type": "word", "name": "next0"}, {"type": "word", "name": "a8"}, {"type": "uint", "name": "len6", "comment": "field comment"}]}
{"op": "category_rename", "path": "/misc", "name": "ip"}
{"op": "type_move", "type": "/net/item", "category": "/new/place"}
{"op": "type_member_add", "type": "/ip/entry_6", "member": "/fs/delta_1", "name": "m16"}
{"op": "category_copy", "path": "/ip", "to": "/new/place", "handler": "keep"}
{"op": "category_rename", "path": "/new/place/ip", "name": "fs3"}
{"op": "type_replace", "type": "/fs/delta_1", "with": "/new/place/item"})" "\n");
  CHECK(a.failed.empty());
  const program::DataTypeRecord* copy = a.editor->types().listed_named("/new/place/fs3/item");
  REQUIRE(copy != nullptr);
  CHECK(member(*copy, "flags2").length == 20);
}

TEST_CASE("a bit-field on a typedef no longer of an integer reads as int, and replacing the typedef passes it by") {
  // Found by the type edit check (seed 212, reduced): BitFieldDBDataType.getTypeDef reads a typedef
  // base only while its base is an enum or an integer, the bit-field otherwise int's; and
  // updateBitFieldDataType (getBaseDataType() != oldDt) then leaves it be when the typedef is
  // replaced. The bit-field took the enum.
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/p", "members": [{"type": "uint", "name": "x"}, {"type": "qword*", "name": "y"}]}
{"op": "type_define", "kind": "typedef", "path": "/t", "type": "short"}
{"op": "type_define", "kind": "typedef", "path": "/tp", "type": "/p"}
{"op": "type_define", "kind": "enum", "path": "/e", "length": 8, "values": [{"name": "E", "value": 30}]}
{"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}, {"type": "int", "name": "b"}]}
{"op": "type_bitfield_insert", "type": "/s", "base": "/t", "bits": 1, "ordinal": 0, "byte_width": 4, "bit_offset": 6, "name": "bf"})" "\n");
  REQUIRE(a.failed.empty());
  const auto bitfield = [&] {
    const program::DataTypeRecord* s = a.editor->types().listed_named("/s");
    REQUIRE(s != nullptr);
    return member(*s, "bf").type;
  };
  CHECK(a.editor->types().name(bitfield()) == "t:1");
  REQUIRE(apply_more(a, R"({"op": "type_replace_definition", "type": "/t", "define": {"kind": "typedef", "path": "/t", "type": "/tp"}})"));
  CHECK(a.editor->types().name(bitfield()) == "int:1");
  CHECK(a.editor->types().length(bitfield()) == 1);  // the byte its bit is in
  REQUIRE(apply_more(a, R"({"op": "type_replace", "type": "/t", "with": "/e"})"));
  CHECK(a.editor->types().name(bitfield()) == "int:1");
  CHECK_FALSE(a.editor->types().bitfield(bitfield())->base.has_value());
}

TEST_CASE("a type copied to the root from another archive makes its own category first, kept though it resolves elsewhere") {
  // Found by the type edit check (seed 7): DataTypeTreeCopyMoveTask creates the type's category
  // before Category.addDataType resolves it; resolved to the copy already filed elsewhere, the
  // category stays, empty.
  if (!test::real_ghidra()) return;
  const std::string clib64 = (test::real_ghidra()->root / "Ghidra/Features/Base/data/typeinfo/generic/generic_clib_64.gdt").string();
  ArchiveRun a = archive_with(R"({"op": "type_copy", "type": "/time.h/timespec", "category": "/x", "from": ")" + clib64 + R"("}
{"op": "type_copy", "type": "/time.h/timespec", "category": "/", "from": ")" + clib64 + R"(", "handler": "replace_empty"})" "\n");
  CHECK(a.failed.empty());
  const std::vector<std::string> categories = a.editor->types().category_paths();
  CHECK(std::ranges::find(categories, "/time.h") != categories.end());
  CHECK(a.editor->types().listed_named("/time.h/timespec") == nullptr);
  CHECK(a.editor->types().listed_named("/x/timespec") != nullptr);
}

TEST_CASE("an editor's copy holds itself for the original wherever what it brings in holds that, so it can't take what holds it") {
  // Found by the type edit check (seed 104, reduced; it recursed until the stack ran out):
  // CompositeViewerDataTypeManager.resolve gives the copy for the original composite at any depth,
  // so the union holding the structure is refused (checkAncestry); and the check reads types a
  // resolve has just made.
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/net/item_2", "members": [{"type": "ulong"}, {"type": "char*"}, {"type": "pointer*", "name": "a6"}]}
{"op": "type_define", "kind": "typedef", "path": "/misc/item", "type": "/net/item_2*"}
{"op": "type_define", "kind": "union", "path": "/net/packet_3", "members": [{"type": "longlong"}, {"type": "/net/item_2", "name": "data0"}, {"type": "/misc/item", "name": "next7"}]}
{"op": "type_edit", "type": "/net/item_2", "edits": [{"op": "type_alignment", "type": "/net/item_2", "alignment": 2}, {"op": "type_member_add", "type": "/net/item_2", "member": "/net/packet_3", "name": "m55"}]})" "\n");
  REQUIRE(a.failed.size() == 1);
  CHECK(a.failed.begin()->first == 3);
  CHECK(a.failed.begin()->second.find("Data type packet_3 has item_2 within it.") != std::string::npos);
  const program::DataTypeRecord* item = a.editor->types().listed_named("/net/item_2");
  REQUIRE(item != nullptr);
  CHECK(item->components.size() == 3);
}

TEST_CASE("a structure editor moves members by dragging: past others as one step, swapped, or placed at an offset") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}, {"type": "short", "name": "b"}, {"type": "char", "name": "c"}]})" "\n", "/s");
  TypeSession& s = *e.session;
  // The last dragged to the top: past each, one step of undo.
  auto moved = s.move_to(RowSelection::row(2), 0);
  REQUIRE_MESSAGE(moved, (moved ? "" : moved.error().message));
  CHECK(shown(s) == "0:1:char:c\n1:4:int:a\n5:2:short:b\n");
  CHECK(moved->ranges == std::vector<std::pair<int, int>>{{0, 1}});
  REQUIRE(s.undo());
  CHECK(shown(s) == "0:4:int:a\n4:2:short:b\n6:1:char:c\n");
  // Alt: two swapped.
  REQUIRE(s.swap(0, 2));
  CHECK(shown(s) == "0:1:char:c\n1:2:short:b\n3:4:int:a\n");
  REQUIRE(s.undo());
  CHECK(shown(s) == "0:4:int:a\n4:2:short:b\n6:1:char:c\n");

  Editing g = editing(R"({"op": "type_define", "kind": "struct", "path": "/g", "members": [{"type": "int", "name": "a"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "char", "name": "c"}]})" "\n", "/g");
  TypeSession& m = *g.session;
  // The map's drag: over undefined bytes, its old bytes undefined after it.
  auto placed = m.place_at(5, 5, false);
  REQUIRE_MESSAGE(placed, (placed ? "" : placed.error().message));
  CHECK(shown(m) == "0:4:int:a\n4:1:undefined:\n5:1:char:c\n6:1:undefined:\n7:1:undefined:\n8:1:undefined:\n");
  // Never over another member.
  auto over = m.place_at(0, 3, false);
  REQUIRE_FALSE(over);
  CHECK(over.error().message == "It would overlap c.");
  // Shift pushes the rest along: taken out, inserted at the offset.
  REQUIRE(m.undo());
  auto pushed = m.place_at(5, 0, true);
  REQUIRE_MESSAGE(pushed, (pushed ? "" : pushed.error().message));
  CHECK(shown(m) == "0:1:char:c\n1:4:int:a\n5:1:undefined:\n6:1:undefined:\n7:1:undefined:\n8:1:undefined:\n");
  CHECK(applied(g) == shown(m));
}

TEST_CASE("a structure editor makes bit-fields: typed as T:n in a packed structure or union, placed in one that isn't") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/p", "packing": 0, "members": [{"type": "int", "name": "a"}, {"type": "int", "name": "b", "comment": "kept"}]})" "\n",
                      "/p");
  TypeSession& p = *e.session;
  auto bits = p.set_type(1, "int:3");
  REQUIRE_MESSAGE(bits, (bits ? "" : bits.error().message));
  const EditorRow b = p.rows()[1];
  CHECK(b.bitfield);
  CHECK(b.bit_size == 3);
  CHECK(b.name == std::optional<std::string>("b"));
  CHECK(b.comment == std::optional<std::string>("kept"));
  CHECK(applied(e) == shown(p));

  Editing g = editing(R"({"op": "type_define", "kind": "struct", "path": "/g", "members": [{"type": "int", "name": "a"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}]})" "\n", "/g");
  TypeSession& n = *g.session;
  // At a byte offset, in storage of four bytes, five bits up.
  auto placed = n.place_bitfield(std::nullopt, 4, 4, 5, "int", 3, "flags", std::nullopt);
  REQUIRE_MESSAGE(placed, (placed ? "" : placed.error().message));
  const EditorRow f = n.rows()[static_cast<std::size_t>(placed->first())];
  CHECK(f.bitfield);
  CHECK(f.offset == 4);
  CHECK(f.bit_offset == 5);
  CHECK(f.bit_size == 3);
  CHECK(f.name == std::optional<std::string>("flags"));
  // Edited: the old one goes, the new one is placed.
  auto moved = n.place_bitfield(placed->first(), 4, 4, 0, "int", 7, "flags", std::nullopt);
  REQUIRE_MESSAGE(moved, (moved ? "" : moved.error().message));
  CHECK(n.rows()[static_cast<std::size_t>(moved->first())].bit_size == 7);
  CHECK(applied(g) == shown(n));
}

TEST_CASE("a type editor's C view writes the type with Ghidra's names and reads it back into type ops") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/geo/s", "members": [{"type": "int", "name": "a", "comment": "the first"}, {"type": "undefined", "length": 1}, {"type": "undefined", "length": 1}, {"type": "dword[2]", "name": "pair"}, {"type": "char *", "name": "p"}, {"type": "undefined", "length": 1}]})" "\n",
                      "/geo/s");
  TypeSession& s = *e.session;
  REQUIRE(s.place_bitfield(std::nullopt, 4, 2, 3, "ushort", 5, "bits", std::nullopt));
  const std::string before = shown(s);
  const EditableC c = editable_c(s, true);
  CHECK(c.text ==
        "struct s {\n"
        "    int a; // the first\n"
        "    ushort bits : 5 __attribute__((offset(0x4), storage(1), bit_offset(3)));\n"
        "    dword pair[2] __attribute__((offset(0x6)));\n"
        "    char * p;\n"
        "} __attribute__((packed, size(0x13))); // in /geo\n");
  REQUIRE(c.lines.size() == 6);
  CHECK(c.lines[3].offset == 6);
  CHECK(c.lines[3].length == 8);
  // Read back unchanged: the type as it was.
  auto same = items_from_c(s, c.text);
  REQUIRE_MESSAGE(same, (same ? "" : same.error().message));
  REQUIRE(s.edit("Edit C", *same));
  CHECK(shown(s) == before);
  CHECK(editable_c(s, true).text == c.text);
  // Edited in C: a member's type, one added at an offset, a name.
  std::string text = c.text;
  text.replace(text.find("char * p;"), 9, "short p;\n    longlong far __attribute__((offset(0x18)));");
  text.replace(text.find(" s {"), 4, " t {");
  text.replace(text.find("size(0x13)"), 10, "size(0x20)");
  auto changed = items_from_c(s, text);
  REQUIRE_MESSAGE(changed, (changed ? "" : changed.error().message));
  REQUIRE(s.edit("Edit C", *changed));
  CHECK(s.name() == "t");
  const std::vector<EditorRow> rows = s.rows();
  CHECK(std::ranges::any_of(rows, [](const EditorRow& r) { return r.name == std::optional<std::string>("far") && r.offset == 0x18 && r.length == 8; }));
  CHECK(applied(e) == shown(s));
  // What can't be read says its line.
  auto wrong = items_from_c(s, "struct t {\n    int a;\n    nosuchtype b;\n};\n");
  REQUIRE_FALSE(wrong);
  CHECK(wrong.error().line == 3);
  CHECK(wrong.error().message == "no data type called nosuchtype");
  // What stands after the type is told at its own line, and only that line.
  auto after = items_from_c(s, "struct t {\n    int a;\n} __attribute__((packed)); // in /geo\n\nint x\nint y\n");
  REQUIRE_FALSE(after);
  CHECK(after.error().line == 5);
  CHECK(after.error().message == "after the end of the type: int x");
}

TEST_CASE("a type editor's C view names a type by its path only where its name isn't enough, and moves it by its comment") {
  Editing e = editing(R"({"op": "type_define", "kind": "struct", "path": "/deep/down/point", "members": [{"type": "int", "name": "x"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/a/twin", "members": [{"type": "int", "name": "x"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/b/twin", "members": [{"type": "char", "name": "c"}, {"type": "char", "name": "d"}]})" "\n"
                      R"({"op": "type_define", "kind": "struct", "path": "/{odd}/s", "members": [{"type": "/deep/down/point", "name": "at"}, {"type": "/deep/down/point *", "name": "to"}, {"type": "/b/twin", "name": "two"}]})" "\n",
                      "/{odd}/s");
  TypeSession& s = *e.session;
  const EditableC c = editable_c(s, true);
  CAPTURE(c.text);
  CHECK(c.text.starts_with("struct s {\n    point at;\n"));
  CHECK(c.text.find("    point * to") != std::string::npos);
  CHECK(c.text.find("    /b/twin two") != std::string::npos);
  CHECK(c.text.ends_with("; // in /{odd}\n"));
  const std::string before = shown(s);
  auto same = items_from_c(s, c.text);
  REQUIRE_MESSAGE(same, (same ? "" : same.error().message));
  REQUIRE(s.edit("Edit C", *same));
  CHECK(shown(s) == before);
  // It stays where it is without the comment, and goes where another one says.
  const std::string plain = c.text.substr(0, c.text.rfind(" // in "));
  auto stays = items_from_c(s, plain);
  REQUIRE(stays);
  CHECK(std::ranges::none_of(*stays, [](const Item& i) { return i.op == "type_move"; }));
  auto moves = items_from_c(s, plain + " // in /else");
  REQUIRE(moves);
  REQUIRE(s.edit("Edit C", *moves));
  CHECK(s.category() == "/else");
}

namespace {

/// An enum editor on an archive's enum.
struct EnumEditing {
  ArchiveRun archive;
  std::unique_ptr<EnumSession> session;
};

EnumEditing enum_editing(const std::string& lines, const std::string& path) {
  EnumEditing out{archive_with(lines), nullptr};
  REQUIRE(out.archive.failed.empty());
  const program::DataTypeRecord* t = out.archive.editor->types().listed_named(path);
  REQUIRE(t != nullptr);
  auto s = EnumSession::open(*out.archive.editor, t->id);
  REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
  out.session = std::move(*s);
  return out;
}

/// What an enum editor shows: its values, a line each, as NAME=VALUE.
std::string shown(const EnumSession& s) {
  std::string out;
  for (const EnumEntry& e : s.values()) out += e.name + "=" + std::to_string(e.value) + (e.comment ? " //" + *e.comment : std::string()) + "\n";
  return out;
}

/// Apply's items applied to the archive, and the enum there opened again.
std::unique_ptr<EnumSession> enum_applied(edit::Editor& editor, const EnumSession& s, bool remove_equates = false) {
  auto items = s.apply_items(remove_equates);
  REQUIRE_MESSAGE(items, (items ? "" : items.error().message));
  ChangeSet cs;
  cs.items = *items;
  auto r = apply_to_archive(editor, cs);
  REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  const program::DataTypeRecord* t = editor.types().listed_named(s.path());
  REQUIRE(t != nullptr);
  auto again = EnumSession::open(editor, t->id);
  REQUIRE(again);
  return std::move(*again);
}

}  // namespace

TEST_CASE("an enum editor adds, edits and removes values as EnumTableModel does") {
  EnumEditing e = enum_editing(R"({"op": "type_define", "kind": "enum", "path": "/c/e", "description": "d", "length": 1, "values": [{"name": "B", "value": 1}, {"name": "A", "value": 0, "comment": "zero"}]})" "\n",
                               "/c/e");
  EnumSession& s = *e.session;
  CHECK(shown(s) == "A=0 //zero\nB=1\n");
  CHECK_FALSE(s.has_changes());
  CHECK(s.signedness() == EnumSession::Signedness::None);
  CHECK(s.range() == std::pair<std::int64_t, std::int64_t>{-128, 255});
  // findNextValue: after the selected row's value, the next one free; row 0's with none.
  auto added = s.add(1);
  REQUIRE(added);
  CHECK(*added == 2);
  CHECK(shown(s) == "A=0 //zero\nB=1\nNew_Name=2\n");
  REQUIRE(s.add(std::nullopt));
  CHECK(shown(s) == "A=0 //zero\nB=1\nNew_Name=2\nNew_Name_(1)=3\n");
  // A value as typed: hex or decimal, the range as if it weren't there.
  REQUIRE(s.set_entry_value(3, "0x80"));
  CHECK(s.signedness() == EnumSession::Signedness::Unsigned);
  auto negative = s.set_entry_value(0, "-1");
  REQUIRE_FALSE(negative);
  CHECK(negative.error().message == "Attempted to add a value outside the range for this enum: (0, 255): -1");
  auto junk = s.set_entry_value(0, "zz");
  REQUIRE_FALSE(junk);
  CHECK(junk.error().message == "Invalid number entered");
  CHECK(s.set_entry_value(0, "").has_value());  // erasing it is ignored
  CHECK(s.shown(0x80, true) == "0x80");
  // Names: none and one it has are refused.
  CHECK(s.set_entry_name(0, "B").error().message == "B already exists");
  CHECK(s.set_entry_name(0, "").error().message == "Please enter a name");
  REQUIRE(s.set_entry_name(2, "C"));
  REQUIRE(s.set_entry_comment(2, "  "));
  CHECK_FALSE(s.values()[2].comment);
  // The size: no smaller than its values need (EnumEditorPanel.validateNewLength).
  CHECK(s.set_entry_value(3, "300").error().message == "Attempted to add a value outside the range for this enum: (-128, 255): 300");
  REQUIRE(s.set_length(2));
  REQUIRE(s.set_entry_value(3, "300"));
  CHECK(s.min_length() == 2);
  CHECK(s.set_length(1).error().message == "Enum size of 1 is smaller than minimum enum size of 2");
  CHECK(shown(s) == "A=0 //zero\nB=1\nC=2\nNew_Name_(1)=300\n");
  REQUIRE(s.remove({1}));
  CHECK(shown(s) == "A=0 //zero\nC=2\nNew_Name_(1)=300\n");
  s.undo();
  CHECK(shown(s) == "A=0 //zero\nB=1\nC=2\nNew_Name_(1)=300\n");
  s.redo();
  CHECK(shown(s) == "A=0 //zero\nC=2\nNew_Name_(1)=300\n");
  // Apply: renamed, described, then replaced whole.
  REQUIRE(s.set_name("f"));
  REQUIRE(s.set_description(std::nullopt));
  auto items = s.apply_items();
  REQUIRE(items);
  REQUIRE(items->size() == 3);
  CHECK((*items)[0].op == "type_rename");
  CHECK((*items)[1].op == "type_description");
  CHECK_FALSE((*items)[1].has("description"));
  CHECK((*items)[2].op == "type_replace_definition");
  auto again = enum_applied(*e.archive.editor, s);
  CHECK(again->path() == "/c/f");
  CHECK(again->length() == 2);
  CHECK_FALSE(again->description());
  CHECK(shown(*again) == "A=0 //zero\nC=2\nNew_Name_(1)=300\n");
  CHECK(e.archive.editor->types().listed_named("/c/e") == nullptr);
}

TEST_CASE("an enum editor's next value wraps to 0 once past the range, and a full enum takes no more") {
  std::string values;
  for (int v = 0; v < 256; ++v) values += std::string(v == 0 ? "" : ", ") + R"({"name": "V)" + std::to_string(v) + R"(", "value": )" + std::to_string(v) + "}";
  EnumEditing e = enum_editing(R"({"op": "type_define", "kind": "enum", "path": "/full", "length": 1, "values": [)" + values + "]}\n", "/full");
  EnumSession& s = *e.session;
  auto full = s.add(255);
  REQUIRE_FALSE(full);
  CHECK(full.error().message == "All possible Enum values have already been used");
  CHECK_FALSE(s.can_undo());
  REQUIRE(s.remove({3}));
  auto wrapped = s.add(254);  // 255 + 1 is past the range: back to 0, on to the free 3
  REQUIRE(wrapped);
  CHECK(s.values()[static_cast<std::size_t>(*wrapped)].value == 3);
}

TEST_CASE("a new enum is made only when its editor applies, and not empty") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/c/s", "members": [{"type": "int", "name": "a"}]})" "\n");
  auto made = EnumSession::open_new(*a.editor, "/c", "New_Enum");
  REQUIRE(made);
  EnumSession& s = **made;
  CHECK(s.is_new());
  CHECK(s.has_changes());
  CHECK(s.apply_items().error().message == "Empty enum is not allowed");
  CHECK(a.editor->types().listed_named("/c/New_Enum") == nullptr);
  REQUIRE(s.add(std::nullopt));
  REQUIRE(s.set_description("an enum"));
  auto again = enum_applied(*a.editor, s);
  CHECK(again->path() == "/c/New_Enum");
  CHECK(again->length() == 1);
  CHECK(again->description() == std::optional<std::string>("an enum"));
  CHECK(shown(*again) == "New_Name=0\n");
}

TEST_CASE("an enum editor's C view writes the enum and reads it back as one step") {
  EnumEditing e = enum_editing(R"({"op": "type_define", "kind": "enum", "path": "/c/e", "length": 2, "values": [{"name": "A", "value": 0, "comment": "zero"}, {"name": "B", "value": -2}]})" "\n", "/c/e");
  EnumSession& s = *e.session;
  CHECK(s.signedness() == EnumSession::Signedness::Signed);
  CHECK(s.as_c(true).text == "enum e __attribute__((size(2))) {\n    B = -0x2,\n    A = 0x0 // zero\n}; // in /c\n");
  CHECK(s.as_c(false).text.find("B = -2,") != std::string::npos);
  // Read back: names, values, comments, the size and the name, as one step of undo.
  auto read = s.from_c("enum __attribute__((category(\"/c\"))) g __attribute__((size(4))) {\n  B = -2,\n  A = 0x10, // sixteen\n  C = 70000\n};\n");
  REQUIRE_MESSAGE(read, (read ? "" : read.error().message));
  CHECK(s.name() == "g");
  CHECK(s.length() == 4);
  CHECK(shown(s) == "B=-2\nA=16 //sixteen\nC=70000\n");
  s.undo();
  CHECK(shown(s) == "B=-2\nA=0 //zero\n");
  CHECK(s.name() == "e");
  // It stays where it is with no comment, and goes where one says.
  REQUIRE(s.from_c("enum e __attribute__((size(2))) {\n  B = -2,\n  A = 0 // zero\n};\n"));
  CHECK(s.category() == "/c");
  REQUIRE(s.from_c("enum e __attribute__((size(2))) {\n  B = -2,\n  A = 0 // zero\n}; // in /d\n"));
  CHECK(s.category() == "/d");
  s.undo();
  auto after = s.from_c("enum e {\n  A = 1\n};\nmore\n");
  REQUIRE_FALSE(after);
  CHECK(after.error().line == 4);
  // A problem at its line, nothing taken.
  auto bad = s.from_c("enum e __attribute__((size(1))) {\n  A = 1,\n  A = 2\n};");
  REQUIRE_FALSE(bad);
  CHECK(bad.error().line == 3);
  CHECK(bad.error().message == "A already exists");
  auto big = s.from_c("enum e __attribute__((size(1))) {\n  A = 1,\n  B = 300\n};");
  REQUIRE_FALSE(big);
  CHECK(big.error().line == 3);
  CHECK(big.error().message == "Attempted to add a value outside the range for this enum: (-128, 255): 300");
  CHECK(shown(s) == "B=-2\nA=0 //zero\n");
  CHECK(s.name() == "e");
}

TEST_CASE("an enum editor finds the equates its values no longer name, and removes them when asked (resolveEquateConflicts)") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ChangeSet define;
  define.items.push_back(item("type_define", {{"kind", text("enum")}, {"path", text("/eq_enum")}, {"length", Value::integer(4)},
                                             {"values", Value::list({Value::object({{"name", text("ONE")}, {"value", Value::integer(1)}}),
                                                                     Value::object({{"name", text("TWO")}, {"value", Value::integer(2)}})})}}));
  REQUIRE(apply(target, define));
  const program::DataTypeRecord* t = copy.editor->types().listed_named("/eq_enum");
  REQUIRE(t != nullptr);
  REQUIRE(t->universal_id != 0);
  const std::string based = "dtID:" + std::to_string(t->universal_id) + ":2";
  ChangeSet equate;
  equate.items.push_back(item("equate_define", {{"name", text(based)}, {"value", Value::integer(2)}}));
  equate.items.push_back(item("equate_define", {{"name", text("PLAIN")}, {"value", Value::integer(2)}}));
  REQUIRE(apply(target, equate));
  auto opened = EnumSession::open(*copy.editor, t->id);
  REQUIRE(opened);
  EnumSession& s = **opened;
  auto none = s.equate_conflicts();
  REQUIRE(none);
  CHECK(none->empty());
  REQUIRE(s.set_entry_value(1, "5"));
  auto conflicts = s.equate_conflicts();
  REQUIRE(conflicts);
  REQUIRE(conflicts->size() == 1);
  CHECK((*conflicts)[0].equate == based);
  CHECK((*conflicts)[0].field == "TWO");
  CHECK((*conflicts)[0].value == 2);
  CHECK((*conflicts)[0].now == std::optional<std::int64_t>(5));
  auto items = s.apply_items(true);
  REQUIRE(items);
  CHECK(items->front().op == "equate_remove");
  ChangeSet cs;
  cs.items = *items;
  REQUIRE(apply(target, cs));
  auto equates = copy.program->equates();
  REQUIRE(equates);
  CHECK(std::ranges::none_of(*equates, [&](const program::Equate& q) { return q.name == based; }));
  CHECK(std::ranges::any_of(*equates, [&](const program::Equate& q) { return q.name == "PLAIN"; }));
}

TEST_CASE("a function definition's signature is applied as Edit Function Signature applies it (DTMEditFunctionSignatureDialog)") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/f/other", "members": [{"type": "int", "name": "x"}]}
{"op": "type_function_signature", "category": "/f", "name": "cb", "return": "int", "params": [{"type": "char *", "name": "s"}, {"type": "int"}], "varargs": true, "convention": "__cdecl"})" "\n");
  REQUIRE_MESSAGE(a.failed.empty(), (a.failed.empty() ? "" : a.failed.begin()->second));
  const auto cb = [&](const std::string& path) {
    const program::DataTypeRecord* t = a.editor->types().listed_named(path);
    REQUIRE(t != nullptr);
    REQUIRE(t->kind == program::TypeKind::FunctionDef);
    return t;
  };
  // An unnamed argument's name is "" (ParameterDefinitionImpl.getName), which the prototype shows.
  const program::DataTypeRecord* made = cb("/f/cb");
  REQUIRE(made->params.size() == 2);
  CHECK(made->params[0].name == std::optional<std::string>("s"));
  CHECK(made->params[1].name == std::optional<std::string>(""));
  CHECK((made->flags & 1) != 0);
  CHECK(a.editor->types().calling_convention_name(made->calling_convention) == "__cdecl");
  CHECK(a.editor->definition_prototype(made->id) == "int cb(char * s, int , ...)");
  // Edited: renamed, its arguments replaced whole, no-return; the convention back to unknown.
  REQUIRE(apply_more(a, R"({"op": "type_function_signature", "type": "/f/cb", "name": "cb2", "return": "void", "params": [{"type": "long", "name": "n"}], "noreturn": true})"));
  const program::DataTypeRecord* edited = cb("/f/cb2");
  REQUIRE(edited->params.size() == 1);
  CHECK(edited->params[0].name == std::optional<std::string>("n"));
  CHECK((edited->flags & 1) == 0);
  CHECK((edited->flags & 2) != 0);
  CHECK(a.editor->types().calling_convention_name(edited->calling_convention) == "unknown");
  // A name another type there has: Java catches setName's exception, and nothing else changes.
  REQUIRE(apply_more(a, R"({"op": "type_function_signature", "type": "/f/cb2", "name": "other", "return": "int", "params": []})"));
  CHECK(cb("/f/cb2")->params.size() == 1);
  // A convention the manager doesn't know is refused before anything changes.
  CHECK_FALSE(apply_more(a, R"({"op": "type_function_signature", "type": "/f/cb2", "name": "cb2", "return": "int", "params": [], "convention": "__bogus"})"));
  CHECK(cb("/f/cb2")->params.size() == 1);
  // Generic names in any case, with or without the underscores (GenericCallingConvention).
  REQUIRE(apply_more(a, R"({"op": "type_function_signature", "type": "/f/cb2", "name": "cb2", "return": "int", "params": [], "convention": "STDCALL"})"));
  CHECK(a.editor->types().calling_convention_name(cb("/f/cb2")->calling_convention) == "STDCALL");
  // A new one of a name that's taken is a .conflict, whatever the handler: the dialog gives it the
  // manager's own archive as its source, and resolve renames a type of a source.
  REQUIRE(apply_more(a, R"({"op": "type_function_signature", "category": "/f", "name": "other", "return": "int", "params": []})"));
  CHECK(a.editor->types().listed_named("/f/other")->kind == program::TypeKind::Composite);
  CHECK(cb("/f/other.conflict")->params.empty());
  REQUIRE(apply_more(a, R"({"op": "type_function_signature", "category": "/f", "name": "cb2", "return": "int", "params": []})"));
  CHECK(a.editor->types().calling_convention_name(cb("/f/cb2")->calling_convention) == "STDCALL");
  CHECK(a.editor->types().calling_convention_name(cb("/f/cb2.conflict")->calling_convention) == "unknown");
}

TEST_CASE("a signature is read as FunctionSignatureParser reads it: varargs after a comma, trailing empty arguments dropped, fixed-length types") {
  ArchiveRun a = archive_with(R"({"op": "type_function_signature", "category": "/", "name": "fn", "return": "int", "params": []})" "\n");
  REQUIRE(a.failed.empty());
  edit::Editor& e = *a.editor;
  const auto parsed = [&](const std::string& text) -> Result<edit::FunctionEdit> {
    auto edit = e.definition_edit(std::nullopt);
    if (!edit) return edit;
    if (auto r = e.parse_signature(*edit, text, true); !r) return std::unexpected(r.error());
    return edit;
  };
  // hasVarArgs: "..." between the last comma and the bracket; `f(...)` has none.
  CHECK_FALSE(parsed("int f(...)")->varargs);
  CHECK(parsed("int f(...)")->params.empty());
  CHECK(parsed("int f(int a, ...)")->varargs);
  CHECK_FALSE(parsed("int f(..., int a)")->varargs);
  // String.split(","): a trailing empty argument is dropped, one between others isn't.
  CHECK(parsed("int f(int a,)")->params.size() == 1);
  CHECK(parsed("int f(int a, ,)").error().message == "Missing parameter");
  CHECK(parsed("int f(int a,,int b)").error().message == "Missing parameter");
  // FIXED_LENGTH: a type of no fixed length isn't one the parser finds.
  CHECK(parsed("string f(void)").error().message == "Can't resolve return type: string");
  CHECK(parsed("int f(fn x)").error().message == "Can't resolve datatype: fn");
  CHECK(parsed("int f(fn * x)")->params.size() == 1);
  // A definition's parameter named param_N keeps the name.
  CHECK(parsed("int f(int param_1)")->params[0].name == "param_1");
  // The prototype Edit Function Signature starts from.
  CHECK(e.definition_prototype(std::nullopt) == "undefined newFunction(void)");
}

TEST_CASE("a category copied within its archive leaves its pointers and arrays be: their copy is themselves (PointerDB.copy)") {
  // Found by the type edit check (seed 306, reduced): a pointer left in a category by a replace
  // was copied as a new pointer in its target's category; Ghidra's copy of it is the pointer
  // itself, which can't be moved, and resolve gives it back.
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "typedef", "path": "/fs/header", "type": "qword*"}
{"op": "type_resolve", "type": "/fs/header**"}
{"op": "type_replace", "type": "/fs/header", "with": "ulong*"}
{"op": "category_copy", "path": "/fs", "to": "/ip", "handler": "replace_empty"})" "\n");
  REQUIRE(a.failed.empty());
  CHECK(a.editor->types().listed_named("/fs/ulong * * *") != nullptr);
  CHECK(a.editor->types().listed_named("/ulong * * *") == nullptr);
  CHECK(a.editor->types().listed_named("/ip/ulong * * *") == nullptr);
}

TEST_CASE("settings in a program: a member's and a built-in's defaults, and a component's by path, kept where Ghidra keeps them") {
  Copy copy;
  if (!copy.open()) return;
  std::string at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!b.initialized() || (b.flags & program::MemoryBlock::Execute) != 0 || b.length < 32) continue;
    bool clear = true;
    for (std::uint64_t o = 0; o < 16 && clear; ++o) clear = !copy.model->defined_unit({b.start.space, b.start.offset + o});
    if (clear) {
      at = b.start.str();
      break;
    }
  }
  if (at.empty()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto ok = [&](const Item& i) {
    auto r = applier.apply(i);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
  };
  ok(item("type_define", {{"kind", text("struct")}, {"path", text("/settings/s")},
                          {"members", Value::list({Value::object({{"type", text("dword")}, {"name", text("a")}}), Value::object({{"type", text("char[4]")}, {"name", text("b")}})})}}));
  ok(item("create_data", {{"address", text(at)}, {"type", text("/settings/s")}}));
  const program::DataTypeManager& types = copy.model->types();
  const program::DataTypeRecord* s = types.listed_named("/settings/s");
  REQUIRE(s != nullptr);
  REQUIRE(s->components.size() == 2);
  const program::Address top = *parse_address(*copy.program, at);
  const program::Address b = {top.space, top.offset + 4};
  const auto stored = [&](program::Address where, std::int64_t type, const std::string& name, std::int64_t key = 0) -> std::optional<std::int64_t> {
    const program::DataSettings::Value* v = copy.model->data_settings().find(types, where, type, name, key);
    return v != nullptr ? v->number : std::nullopt;
  };
  const std::int64_t dword = s->components[0].type;
  // A member's default (ComponentDBSettings): by its record key, read before the type's.
  ok(item("type_setting", {{"type", text("/settings/s")}, {"ordinal", Value::integer(0)}, {"name", text("format")}, {"value", Value::integer(1)}}));
  CHECK(stored(top, dword, "format", s->components[0].key) == std::optional<std::int64_t>(1));
  CHECK_FALSE(stored(top, dword, "format"));
  // A built-in's default in a program: only a key of its own settings (isBuiltInSettingAllowed).
  ok(item("type_setting", {{"type", text("dword")}, {"name", text("format")}, {"value", Value::integer(3)}}));
  ok(item("type_setting", {{"type", text("dword")}, {"name", text("charset")}, {"value", text("UTF-8")}}));
  CHECK(stored(top, dword, "format") == std::optional<std::int64_t>(3));
  CHECK(copy.model->data_settings().find(types, top, dword, "charset") == nullptr);
  // An instance setting of a component by path; one the type doesn't offer is ignored.
  ok(item("data_setting", {{"address", text(at)}, {"path", Value::list({Value::integer(0)})}, {"name", text("format")}, {"value", Value::integer(2)}}));
  CHECK(stored(top, dword, "format", s->components[0].key) == std::optional<std::int64_t>(2));
  ok(item("data_setting", {{"address", text(at)}, {"path", Value::list({Value::integer(0)})}, {"name", text("charset")}, {"value", text("UTF-8")}}));
  CHECK(copy.model->data_settings().find(types, top, dword, "charset") == nullptr);
  // An array element's are the outermost array's (getDataSettingsAddress); a charset is a string.
  ok(item("data_setting", {{"address", text(at)}, {"path", Value::list({Value::integer(1), Value::integer(2)})}, {"name", text("charset")}, {"value", text("UTF-8")}}));
  const program::DataSettings::Value* charset = copy.model->data_settings().find(types, b, s->components[1].type, "charset");
  REQUIRE(charset != nullptr);
  CHECK(charset->text == std::optional<std::string>("UTF-8"));
  CHECK(copy.model->data_settings().find(types, program::Address{b.space, b.offset + 2}, s->components[1].type, "charset") == nullptr);
  const auto unit = copy.model->data_unit(top, {1, 2});
  REQUIRE(unit);
  CHECK(unit->settings_address == b);
  CHECK_FALSE(unit->parent_composite);
  const auto member = copy.model->data_unit(top, {1});
  REQUIRE(member);
  CHECK(member->parent_composite == std::optional<std::int64_t>(s->id));
  CHECK(member->ordinal == 1);
  // A legacy charset, decoded through iconv: windows-1252's euro, Shift_JIS's hiragana.
  const program::Address text_at{top.space, top.offset + 16};
  ok(item("write_bytes", {{"address", text(text_at.str())}, {"hex", Value::bytes({0x80, 0x41, 0x00, 0x82, 0xa0, 0x00})}}));
  ok(item("create_data", {{"address", text(text_at.str())}, {"type", text("string")}}));
  const auto shown = [&](program::Address where) {
    const auto& all = copy.model->defined_data();
    const auto it = all.find(where);
    REQUIRE(it != all.end());
    auto v = program::value_representation(*copy.program, copy.model->types(), copy.model->data_settings(), nullptr, it->second);
    return v ? *v : "<" + v.error().message + ">";
  };
  ok(item("data_setting", {{"address", text(text_at.str())}, {"name", text("charset")}, {"value", text("windows-1252")}}));
  CHECK(shown(text_at) == "\"\u20acA\"");
  // Render non-ASCII Unicode: as its bytes in the charset, or as an escape.
  ok(item("data_setting", {{"address", text(text_at.str())}, {"name", text("renderUnicode")}, {"value", Value::integer(1)}}));
  CHECK(shown(text_at) == "80h,\"A\"");
  ok(item("data_setting", {{"address", text(text_at.str())}, {"name", text("renderUnicode")}, {"value", Value::integer(2)}}));
  CHECK(shown(text_at) == "\"\\u20ACA\"");
  const program::Address sjis_at{top.space, top.offset + 19};
  ok(item("create_data", {{"address", text(sjis_at.str())}, {"type", text("string")}}));
  ok(item("data_setting", {{"address", text(sjis_at.str())}, {"name", text("charset")}, {"value", text("Shift_JIS")}}));
  CHECK(shown(sjis_at) == "\"\u3042\"");
  // The listing took each step's settings in as they changed: what reading them again gives, and
  // again after steps undone (their records gone).
  const auto read_again = [&] {
    auto fresh = program::DataSettings::load(*copy.program);
    REQUIRE(fresh);
    return *fresh;
  };
  CHECK(copy.model->data_settings() == read_again());
  for (int i = 0; i < 6; ++i) {
    REQUIRE(copy.editor->undo());
    copy.model->apply(copy.editor->changes());
    CHECK(copy.model->data_settings() == read_again());
  }
}

TEST_CASE("a replacement that holds what it would replace is added as a .conflict, as REPLACE_EXISTING falls through to RENAME_AND_ADD") {
  // Found by the type edit check (seed 11, reduced): updateExistingDataType's checkAncestry throws
  // DataTypeDependencyException, which resolve catches and goes on to add a .conflict; the copy
  // was refused.
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "union", "path": "/a/record", "members": [{"type": "int", "name": "x"}]}
{"op": "type_define", "kind": "union", "path": "/b/record", "members": [{"type": "/a/record", "name": "inner"}]}
{"op": "type_copy", "type": "/b/record", "category": "/a", "handler": "replace"})" "\n");
  CHECK(a.failed.empty());
  const program::DataTypeRecord* copied = a.editor->types().listed_named("/a/record.conflict");
  REQUIRE(copied != nullptr);
  REQUIRE(copied->components.size() == 1);
  CHECK(a.editor->types().path(copied->components[0].type) == "/a/record");
}

TEST_CASE("an architecture change stores a structure's alignment under the new organization only where its fixup changed it (adjustNonPackedComponents)") {
  // Found by the type edit check (seed 4, reduced): a structure that isn't packed, machine aligned,
  // whose members grew under the new organization is repacked, which stores getNonPackedAlignment
  // anew (AARCH64's machine alignment is 4); one the fixup leaves alone keeps what it had.
  const compat::Profile& profile = compat::newest_profile();
  auto store = edit::create_file_archive_database(std::nullopt, profile, 1700000000000);
  REQUIRE(store);
  auto editor = edit::Editor::open_archive(*store, "mine", edit::ArchiveKind::File, profile);
  REQUIRE(editor);
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.language_info = [](const std::string& id) -> std::optional<LanguageInfo> {
    if (id == "AARCH64:LE:64:v8A") return LanguageInfo{"1.8", "AARCH64", 64};
    return std::nullopt;
  };
  auto changes = from_json(R"({"op": "type_define", "kind": "struct", "path": "/slot", "description": "", "packing": 4, "members": [{"type": "uchar[3]", "name": "b1"}, {"type": "char", "bits": 4}]}
{"op": "type_define", "kind": "struct", "path": "/net/ip/beta_6", "members": [{"type": "/slot*"}]}
{"op": "type_define", "kind": "union", "path": "/net/ip/alpha_5", "members": [{"type": "/net/ip/beta_6", "name": "b3"}, {"type": "uchar*", "name": "count8"}, {"type": "word*", "name": "a6"}, {"type": "double", "name": "data9"}]}
{"op": "type_define", "kind": "union", "path": "/net/ip/beta_4", "description": "made by edit-check", "members": [{"type": "ushort", "name": "flags0", "comment": "field comment"}, {"type": "byte", "comment": "field comment"}, {"type": "/slot", "name": "len9"}, {"type": "/net/ip/alpha_5*", "name": "b4"}]}
{"op": "type_define", "kind": "struct", "path": "/net/item_3", "members": [{"type": "/slot*", "name": "len6"}, {"type": "/net/ip/beta_6*", "name": "a3"}, {"type": "/net/ip/beta_4", "name": "a0"}, {"type": "/net/ip/beta_6", "name": "count2"}]}
{"op": "type_define", "kind": "struct", "path": "/net/ip/entry", "description": "made by edit-check", "packing": 0, "members": [{"type": "pointer", "name": "next4"}, {"type": "double", "name": "next5"}, {"type": "int", "name": "count5"}, {"type": "short*", "name": "b5"}]}
{"op": "type_define", "kind": "struct", "path": "/fs/record_7", "members": [{"type": "/net/item_3*", "name": "count2"}, {"type": "/net/ip/entry", "name": "count3"}]}
{"op": "type_alignment", "type": "/fs/record_7", "alignment": "machine"}
{"op": "type_define", "kind": "struct", "path": "/fs/q", "members": [{"type": "int", "name": "a"}]}
{"op": "type_alignment", "type": "/fs/q", "alignment": "machine"}
{"op": "archive_architecture", "language": "AARCH64:LE:64:v8A", "compiler": "default"})" "\n");
  REQUIRE(changes);
  auto applied = apply_to_archive(**editor, *changes, options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().message));
  CHECK(applied->failures.empty());
  const program::DataTypeManager& types = (*editor)->types();
  CHECK(types.alignment(types.listed_named("/fs/record_7")->id) == 4);
  CHECK(types.alignment(types.listed_named("/fs/q")->id) == 8);
}

TEST_CASE("a structure editor carries its members' default settings into its copy and back on Apply, in a program (cloneAllComponentSettings)") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto ok = [&](const Item& i) {
    auto r = applier.apply(i);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
  };
  ok(item("type_define", {{"kind", text("struct")}, {"path", text("/settings/m")},
                          {"members", Value::list({Value::object({{"type", text("dword")}, {"name", text("a")}}), Value::object({{"type", text("word")}, {"name", text("b")}})})}}));
  ok(item("type_setting", {{"type", text("/settings/m")}, {"ordinal", Value::integer(0)}, {"name", text("format")}, {"value", Value::integer(1)}}));
  const program::DataTypeRecord* m = copy.editor->types().listed_named("/settings/m");
  REQUIRE(m != nullptr);
  const std::int64_t m_id = m->id;  // an apply makes the records anew: `m` doesn't outlive one
  auto session = TypeSession::open(*copy.editor, m_id);
  REQUIRE(session);
  // In the copy: the member's setting, cloned.
  auto in_copy = (*session)->view().editor().member_settings((*session)->composite());
  REQUIRE(in_copy);
  REQUIRE(in_copy->size() == 2);
  CHECK((*in_copy)[0].at("format") == edit::Editor::SettingValue(std::int64_t{1}));
  // A field's setting staged, the type renamed; Apply puts both back.
  REQUIRE((*session)->edit("Default word Settings", {item("type_setting", {{"type", text("/settings/m")}, {"ordinal", Value::integer(1)}, {"name", text("endian")},
                                                                              {"value", Value::integer(2)}})}));
  REQUIRE((*session)->set_field_name(0, "first"));
  ChangeSet cs;
  cs.items.push_back((*session)->apply_item());
  REQUIRE(apply(target, cs));
  auto after = copy.editor->member_settings(m_id);
  REQUIRE(after);
  REQUIRE(after->size() == 2);
  CHECK((*after)[0].at("format") == edit::Editor::SettingValue(std::int64_t{1}));
  CHECK((*after)[1].at("endian") == edit::Editor::SettingValue(std::int64_t{2}));
}

TEST_CASE("a nested structure's field settings, edited in place in a program, are applied with it") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto ok = [&](const Item& i) {
    auto r = applier.apply(i);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().to_string()));
  };
  ok(item("type_define", {{"kind", text("struct")}, {"path", text("/settings/in")},
                          {"members", Value::list({Value::object({{"type", text("dword")}, {"name", text("a")}}), Value::object({{"type", text("word")}, {"name", text("b")}})})}}));
  ok(item("type_setting", {{"type", text("/settings/in")}, {"ordinal", Value::integer(0)}, {"name", text("format")}, {"value", Value::integer(1)}}));
  ok(item("type_define", {{"kind", text("struct")}, {"path", text("/settings/out")},
                          {"members", Value::list({Value::object({{"type", text("/settings/in")}, {"name", text("in")}}), Value::object({{"type", text("byte")}, {"name", text("c")}})})}}));
  const program::DataTypeRecord* out = copy.editor->types().listed_named("/settings/out");
  const program::DataTypeRecord* in = copy.editor->types().listed_named("/settings/in");
  REQUIRE(out != nullptr);
  REQUIRE(in != nullptr);
  const std::int64_t in_id = in->id;
  auto session = TypeSession::open(*copy.editor, out->id);
  REQUIRE(session);
  TypeSession& s = **session;
  const std::optional<std::int64_t> nested = s.nested_of(s.rows()[0].type);
  REQUIRE(nested);
  // The nested one's settings came with it, as its own editor's would.
  auto cloned = s.view().editor().member_settings(*nested);
  REQUIRE(cloned);
  REQUIRE(cloned->size() == 2);
  CHECK((*cloned)[0].at("format") == edit::Editor::SettingValue(std::int64_t{1}));
  CHECK_FALSE(s.has_changes());
  // A field's setting staged in place: a change, applied with it.
  s.set_focus(nested);
  REQUIRE(s.edit("Default word Settings", {item("type_setting", {{"type", text(s.path())}, {"ordinal", Value::integer(1)}, {"name", text("endian")}, {"value", Value::integer(2)}})}));
  s.set_focus(std::nullopt);
  CHECK(s.has_changes());
  ChangeSet cs;
  cs.items.push_back(s.apply_item());
  REQUIRE(apply(target, cs));
  auto after = copy.editor->member_settings(in_id);
  REQUIRE(after);
  REQUIRE(after->size() == 2);
  CHECK((*after)[0].at("format") == edit::Editor::SettingValue(std::int64_t{1}));
  CHECK((*after)[1].at("endian") == edit::Editor::SettingValue(std::int64_t{2}));
}

// --- Sync with a source archive (DataTypeSynchronizer) ------------------------------------------

namespace {

/// A ChangeSet applied to one archive, others reachable by name.
Result<void> apply_with(edit::Editor& target, const std::string& lines, const std::map<std::string, edit::Editor*>& others) {
  auto changes = from_json(lines);
  if (!changes) return std::unexpected(changes.error());
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::One;
  options.type_sources = [&](const std::string& name) -> const program::DataTypeManager* {
    const auto it = others.find(name);
    return it == others.end() ? nullptr : &it->second->types();
  };
  auto r = apply_to_archive(target, *changes, options);
  if (!r) return std::unexpected(r.error());
  return {};
}

}  // namespace

TEST_CASE("a type taken from an archive is updated, reverted, committed, associated and disassociated as Ghidra's synchronizer does") {
  ArchiveRun lib = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}, {"type": "int", "name": "b"}]})" "\n");
  ArchiveRun client = archive_with("");
  REQUIRE(lib.editor->types().universal_id() != client.editor->types().universal_id());
  std::map<std::string, edit::Editor*> both{{"lib", lib.editor.get()}, {"client", client.editor.get()}};
  REQUIRE(apply_with(*client.editor, R"({"op": "type_copy", "type": "/s", "category": "/", "from": "lib"})", both));
  const auto id_in = [](edit::Editor& e, const std::string& path) {
    const program::DataTypeRecord* t = e.types().listed_named(path);
    REQUIRE(t != nullptr);
    return t->id;
  };
  const auto state = [&] { return edit::sync_state(client.editor->types(), id_in(*client.editor, "/s"), &lib.editor->types()); };
  const auto names = [&](edit::Editor& e) {
    std::string out;
    std::vector<program::TypeComponent> parts = e.types().find(id_in(e, "/s"))->components;
    std::ranges::sort(parts, {}, &program::TypeComponent::ordinal);
    for (const auto& c : parts) out += c.name.value_or("-") + " ";
    return out;
  };
  CHECK(state() == edit::SyncState::InSync);
  // Changed here: to commit; Revert is the archive's again.
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  REQUIRE(apply_with(*client.editor, R"({"op": "type_member_edit", "type": "/s", "ordinal": 0, "name": "mine"})", both));
  CHECK(state() == edit::SyncState::Commit);
  REQUIRE(apply_with(*client.editor, R"({"op": "type_update", "type": "/s", "from": "lib"})", both));
  CHECK(names(*client.editor) == "a b ");
  CHECK(state() == edit::SyncState::InSync);
  // Changed there: to update; Update takes it.
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  REQUIRE(apply_with(*lib.editor, R"({"op": "type_member_edit", "type": "/s", "ordinal": 1, "name": "theirs"})", both));
  CHECK(state() == edit::SyncState::Update);
  REQUIRE(apply_with(*client.editor, R"({"op": "type_update", "type": "/s", "from": "lib"})", both));
  CHECK(names(*client.editor) == "a theirs ");
  CHECK(state() == edit::SyncState::InSync);
  // Commit: the client's side, then the archive's.
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  REQUIRE(apply_with(*client.editor, R"({"op": "type_member_edit", "type": "/s", "ordinal": 0, "name": "first"})", both));
  REQUIRE(apply_with(*client.editor, R"({"op": "type_sync_mark", "type": "/s"})", both));
  REQUIRE(apply_with(*lib.editor, R"({"op": "type_commit", "type": "/s", "from": "client"})", both));
  CHECK(names(*lib.editor) == "first theirs ");
  CHECK(state() == edit::SyncState::InSync);
  // A type of the client's own, associated with the archive and committed to it, keeps its identity there.
  REQUIRE(apply_with(*client.editor, R"({"op": "type_define", "kind": "struct", "path": "/own", "members": [{"type": "short", "name": "x"}]})", both));
  CHECK(edit::sync_state(client.editor->types(), id_in(*client.editor, "/own"), &lib.editor->types()) == edit::SyncState::Orphan);
  REQUIRE(apply_with(*client.editor, R"({"op": "type_associate", "type": "/own", "archive": "lib"})" "\n" R"({"op": "type_sync_mark", "type": "/own"})", both));
  REQUIRE(apply_with(*lib.editor, R"({"op": "type_commit", "type": "/own", "from": "client"})", both));
  const program::DataTypeRecord* own_here = client.editor->types().listed_named("/own");
  const program::DataTypeRecord* own_there = lib.editor->types().listed_named("/own");
  REQUIRE(own_here != nullptr);
  REQUIRE(own_there != nullptr);
  CHECK(own_here->universal_id == own_there->universal_id);
  CHECK(own_here->source_archive == lib.editor->types().universal_id());
  CHECK(edit::sync_state(client.editor->types(), own_here->id, &lib.editor->types()) == edit::SyncState::InSync);
  // Marked synchronized: the archive's record here not dirty.
  REQUIRE(apply_with(*client.editor, R"({"op": "archive_mark_synchronized", "from": "lib"})", both));
  const auto rec = client.editor->types().source_archives().find(lib.editor->types().universal_id());
  REQUIRE(rec != client.editor->types().source_archives().end());
  CHECK_FALSE(rec->second.dirty);
  // Disassociated: its own, a new identity.
  const std::int64_t uid = client.editor->types().listed_named("/s")->universal_id;
  REQUIRE(apply_with(*client.editor, R"({"op": "type_disassociate", "type": "/s"})", both));
  const program::DataTypeRecord* gone = client.editor->types().listed_named("/s");
  CHECK(gone->source_archive == 0);
  CHECK(gone->universal_id != uid);
}

TEST_CASE("the sync dialog's clean-up, Refresh and removing or renaming a source archive work as Ghidra's synchronizer") {
  ArchiveRun lib = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}, {"type": "int", "name": "b"}]})" "\n"
                                R"({"op": "type_define", "kind": "struct", "path": "/t", "members": [{"type": "char", "name": "c"}]})" "\n");
  ArchiveRun client = archive_with("");
  std::map<std::string, edit::Editor*> both{{"lib", lib.editor.get()}, {"client", client.editor.get()}};
  REQUIRE(apply_with(*client.editor, R"({"op": "type_copy", "type": "/s", "category": "/", "from": "lib"})" "\n"
                                     R"({"op": "type_copy", "type": "/t", "category": "/", "from": "lib"})", both));
  const std::int64_t lib_id = lib.editor->types().universal_id();
  const auto state = [&](const std::string& path) {
    const program::DataTypeRecord* t = client.editor->types().listed_named(path);
    REQUIRE(t != nullptr);
    return edit::sync_state(client.editor->types(), t->id, &lib.editor->types());
  };
  const auto record = [&]() -> const program::SourceArchiveRecord* {
    const auto it = client.editor->types().source_archives().find(lib_id);
    return it == client.editor->types().source_archives().end() ? nullptr : &it->second;
  };
  REQUIRE(record() != nullptr);
  CHECK(edit::associated_types(client.editor->types(), lib_id).size() == 2);
  // Changed and changed back: out of sync by its times alone, which the clean-up syncs.
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  REQUIRE(apply_with(*client.editor, R"({"op": "type_member_edit", "type": "/s", "ordinal": 0, "name": "x"})", both));
  REQUIRE(apply_with(*client.editor, R"({"op": "type_member_edit", "type": "/s", "ordinal": 0, "name": "a"})", both));
  CHECK(state("/s") == edit::SyncState::Commit);
  // The tree's state with the archive closed: changed since its sync.
  CHECK(edit::tree_sync_state(client.editor->types(), *client.editor->types().listed_named("/s"), nullptr) == edit::SyncState::Commit);
  CHECK(edit::tree_sync_state(client.editor->types(), *client.editor->types().listed_named("/t"), nullptr) == edit::SyncState::InSync);
  // A real change stays out of sync.
  REQUIRE(apply_with(*client.editor, R"({"op": "type_member_edit", "type": "/t", "ordinal": 0, "name": "mine"})", both));
  REQUIRE(apply_with(*client.editor, R"({"op": "archive_sync_clean", "from": "lib"})", both));
  CHECK(state("/s") == edit::SyncState::InSync);
  CHECK(state("/t") == edit::SyncState::Commit);
  CHECK(record()->dirty);
  // Nothing real left: the clean-up marks the archive synchronized.
  REQUIRE(apply_with(*client.editor, R"({"op": "type_update", "type": "/t", "from": "lib"})", both));
  REQUIRE(apply_with(*client.editor, R"({"op": "archive_sync_clean", "from": "lib"})", both));
  CHECK_FALSE(record()->dirty);
  CHECK(record()->last_sync == lib.editor->types().source_archives().at(0).last_sync);
  // In sync by its times while it differs: Refresh makes it a conflict, the record dirty.
  REQUIRE(apply_with(*client.editor, R"({"op": "type_member_edit", "type": "/s", "ordinal": 1, "name": "changed"})" "\n"
                                     R"({"op": "type_sync_times", "type": "/s", "from": "lib"})", both));
  CHECK(state("/s") == edit::SyncState::InSync);
  REQUIRE(apply_with(*client.editor, R"({"op": "archive_refresh_sync", "from": "lib"})", both));
  CHECK(state("/s") == edit::SyncState::Conflict);
  CHECK(state("/t") == edit::SyncState::InSync);
  CHECK(record()->dirty);
  CHECK(record()->last_sync == 0);
  // The record renamed, then named as the archive is again.
  REQUIRE(client.editor->step("rename", [&]() -> Result<void> { return client.editor->rename_source_archive(lib_id, "old name"); }).has_value());
  CHECK(record()->name == "old name");
  REQUIRE(apply_with(*client.editor, R"({"op": "archive_source_name", "from": "lib"})", both));
  CHECK(record()->name == lib.editor->types().manager_name());
  // Removed: every type taken from it the client's own, and no record.
  char hex[32];
  std::snprintf(hex, sizeof hex, "%llx", static_cast<unsigned long long>(lib_id));
  REQUIRE(apply_with(*client.editor, std::string(R"({"op": "archive_remove_source", "archive_id": ")") + hex + R"("})", both));
  CHECK(record() == nullptr);
  CHECK(client.editor->types().listed_named("/s")->source_archive == 0);
  CHECK(client.editor->types().listed_named("/t")->source_archive == 0);
  CHECK(edit::associated_types(client.editor->types(), lib_id).empty());
}

TEST_CASE("associating a type taken from the archive already leaves what it holds alone, but a commit's associates it (SourceArchiveDB.equals)") {
  ArchiveRun lib = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/other", "members": [{"type": "int", "name": "z"}]})" "\n");
  ArchiveRun client = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a"}]})" "\n");
  std::map<std::string, edit::Editor*> both{{"lib", lib.editor.get()}, {"client", client.editor.get()}};
  REQUIRE(apply_with(*client.editor, R"({"op": "type_associate", "type": "/s", "archive": "lib"})", both));
  // A type of its own put in it afterwards.
  REQUIRE(apply_with(*client.editor, R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 1, "values": [{"name": "A", "value": 1}]})" "\n"
                                     R"({"op": "type_member_add", "type": "/s", "member": "/e", "name": "m"})", both));
  const auto source_of = [&](const std::string& path) { return client.editor->types().listed_named(path)->source_archive; };
  const std::int64_t lib_id = lib.editor->types().universal_id();
  CHECK(source_of("/s") == lib_id);
  REQUIRE(apply_with(*client.editor, R"({"op": "type_associate", "type": "/s", "archive": "lib"})", both));
  CHECK(source_of("/e") == 0);
  REQUIRE(apply_with(*client.editor, R"({"op": "type_associate", "type": "/s", "archive": "lib", "commit": true})", both));
  CHECK(source_of("/e") == lib_id);
  // A commit's needs the archive's record here.
  ArchiveRun lone = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/t", "members": [{"type": "int", "name": "a"}]})" "\n");
  std::map<std::string, edit::Editor*> pair{{"lib", lib.editor.get()}, {"lone", lone.editor.get()}};
  CHECK_FALSE(apply_with(*lone.editor, R"({"op": "type_associate", "type": "/t", "archive": "lib", "commit": true})", pair));
}

TEST_CASE("an automatic change keeps a type's change time: a union refitting a member, an enum emptied at its size") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 4, "values": [{"name": "A", "value": 1}]})" "\n"
                              R"({"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "/e", "name": "m"}]})" "\n");
  REQUIRE(a.failed.empty());
  const auto last = [&](const std::string& path) { return a.editor->types().listed_named(path)->last_change; };
  const std::int64_t union_before = last("/u"), enum_before = last("/e");
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  // EnumDB.replaceWith of no values at the same size: no updateRecord(record, true).
  REQUIRE(apply_more(a, R"({"op": "type_replace_definition", "type": "/e", "define": {"kind": "enum", "path": "/x", "length": 4, "values": []}})" "\n"));
  CHECK(last("/e") == enum_before);
  // A new size: the enum's time moves; the union fits it again (UnionDB.dataTypeSizeChanged, an
  // automatic change), its own stays.
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  REQUIRE(apply_more(a, R"({"op": "type_replace_definition", "type": "/e", "define": {"kind": "enum", "path": "/x", "length": 1, "values": []}})" "\n"));
  CHECK(last("/e") != enum_before);
  CHECK(a.editor->types().length(a.editor->types().listed_named("/u")->id) == 1);
  CHECK(last("/u") == union_before);
  // A pointer has no source archive: disassociating it, or marking it committed, does nothing.
  REQUIRE(apply_more(a, R"({"op": "type_disassociate", "type": "/u *"})" "\n" R"({"op": "type_sync_mark", "type": "/u *"})" "\n"));
}

TEST_CASE("a structure's length, packing and alignment move its change time only when they change it (StructureDB.setLength, setStoredPackingValue)") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "x"}]})" "\n"
                              R"({"op": "type_define", "kind": "struct", "path": "/p", "packing": 0, "members": [{"type": "int", "name": "y"}]})" "\n");
  REQUIRE(a.failed.empty());
  const auto last = [&](const std::string& path) { return a.editor->types().listed_named(path)->last_change; };
  std::int64_t s_before = last("/s"), p_before = last("/p");
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  // Already so: nothing written.
  REQUIRE(apply_more(a, R"({"op": "type_length", "type": "/s", "length": 4})" "\n" R"({"op": "type_length", "type": "/p", "length": 32})" "\n"
                        R"({"op": "type_packing", "type": "/s", "packing": "disabled"})" "\n" R"({"op": "type_packing", "type": "/p", "packing": "default"})" "\n"
                        R"({"op": "type_alignment", "type": "/s", "alignment": "default"})" "\n"));
  CHECK(last("/s") == s_before);
  CHECK(last("/p") == p_before);
  // A new length: adjustNonPackedComponents updates the record with its time.
  REQUIRE(apply_more(a, R"({"op": "type_length", "type": "/s", "length": 25})" "\n"));
  CHECK(a.editor->types().length(a.editor->types().listed_named("/s")->id) == 25);
  CHECK(last("/s") != s_before);
}

TEST_CASE("an associated structure resized keeps its time in the archive, so it's one to commit (StructureDB.setLength)") {
  ArchiveRun lib = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/other", "members": [{"type": "int", "name": "z"}]})" "\n");
  ArchiveRun client = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/d", "members": [{"type": "word[4]", "name": "a6"}]})" "\n"
                                   R"({"op": "type_alignment", "type": "/d", "alignment": 1})" "\n");
  REQUIRE(client.failed.empty());
  std::map<std::string, edit::Editor*> both{{"lib", lib.editor.get()}, {"client", client.editor.get()}};
  REQUIRE(apply_with(*client.editor, R"({"op": "type_associate", "type": "/d", "archive": "lib"})", both));
  const auto d = [&] { return client.editor->types().listed_named("/d"); };
  CHECK(d()->last_change == d()->source_sync);
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  REQUIRE(apply_with(*client.editor, R"({"op": "type_length", "type": "/d", "length": 25})", both));
  CHECK(client.editor->types().length(d()->id) == 25);
  CHECK(d()->last_change != d()->source_sync);
}

TEST_CASE("a union's add, insert and delete move its change time only when its length or alignment changes (UnionDB.repack)") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "int", "name": "i"}, {"type": "char", "name": "c"}, {"type": "short", "name": "s"}]})" "\n");
  REQUIRE(a.failed.empty());
  const auto last = [&] { return a.editor->types().listed_named("/u")->last_change; };
  std::int64_t before = last();
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  // A member no longer than it, a bit-field, one taken away: the same length and alignment.
  REQUIRE(apply_more(a, R"({"op": "type_member_add", "type": "/u", "member": "char", "name": "d"})" "\n"
                        R"({"op": "type_bitfield_insert", "type": "/u", "base": "char", "bits": 3, "name": "b"})" "\n"
                        R"({"op": "type_member_delete", "type": "/u", "ordinals": [1]})" "\n"));
  CHECK(last() == before);
  // Two taken away from one that isn't packed: delete(Set) updates its record with its time.
  REQUIRE(apply_more(a, R"({"op": "type_member_delete", "type": "/u", "ordinals": [1, 2]})" "\n"));
  CHECK(last() != before);
  before = last();
  std::this_thread::sleep_for(std::chrono::milliseconds(5));
  // A longer member: a new length.
  REQUIRE(apply_more(a, R"({"op": "type_member_add", "type": "/u", "member": "double", "name": "x"})" "\n"));
  CHECK(last() != before);
}

TEST_CASE("Export C Header writes as DataTypeWriter does, another manager's types cloned (StructureDataType.doReplaceWithNonPacked)") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/e", "packing": 1, "members": []})" "\n"
                              R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "/e", "name": "m"}]})" "\n"
                              R"({"op": "type_define", "kind": "enum", "path": "/k", "length": 4, "values": [{"name": "B", "value": 2}, {"name": "A", "value": -1, "comment": "neg"}]})" "\n"
                              R"({"op": "type_define", "kind": "typedef", "path": "/t", "type": "/s *"})" "\n");
  REQUIRE(a.failed.empty());
  const auto exported = [&](bool other) {
    std::map<std::int64_t, edit::DataTypePtr> made;
    edit::CHeaderOptions options;
    options.other_manager = other;
    auto text = edit::write_c_header(*a.editor, [&]() -> Result<std::vector<edit::DataTypePtr>> {
      std::vector<edit::DataTypePtr> out;
      for (const std::int64_t id : edit::tree_order(a.editor->types())) {
        auto t = edit::archive_type(a.editor->types(), id, made);
        if (!t) return std::unexpected(t.error());
        out.push_back(*t);
      }
      return out;
    }, options);
    edit::release_archive_types(made);
    REQUIRE(text);
    return *text;
  };
  const std::string own = exported(false);
  CHECK(own == "typedef unsigned char   undefined;\n\n"
               "typedef struct e e, *Pe;\n\nstruct e {\n};\n\n"
               "typedef enum k {\n    A=-1 /* neg */,\n    B=2\n} k;\n\n"
               // A body written already is written again for a structure holding it by value: the
               // dependency graph forgets what it popped (DeterministicDependencyGraph), as Ghidra's.
               "typedef struct s s, *Ps;\n\nstruct e {\n};\n\nstruct s {\n    struct e m;\n};\n\n"
               "typedef struct s *t;\n\n");
  // Cloned, a structure of no length stays of none (isZeroLength() ? 0 : getLength()): no
  // undefined byte after its zero-length member.
  CHECK(exported(true) == own);
}

TEST_CASE("the compilable header renames the implementation's names and lays out by offsets what C can't lay out so") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/__fsid_t", "members": [{"type": "int", "name": "__val"}, {"type": "int", "name": "_lower"}]})" "\n"
                              R"({"op": "type_define", "kind": "enum", "path": "/features", "length": 4, "values": [{"name": "__WORDSIZE", "value": 64}, {"name": "_FEATURES_H", "value": 1}, {"name": "plain", "value": 2}]})" "\n"
                              R"({"op": "type_function_signature", "name": "any", "return": "int", "params": [], "varargs": true})" "\n"
                              R"({"op": "type_define", "kind": "typedef", "path": "/none", "type": "char[0]"})" "\n"
                              R"({"op": "type_define", "kind": "struct", "path": "/a4", "packing": 1, "members": [{"type": "short", "name": "x"}, {"type": "char", "name": "y"}]})" "\n"
                              R"({"op": "type_alignment", "type": "/a4", "alignment": 4})" "\n"
                              R"({"op": "type_define", "kind": "struct", "path": "/holder", "packing": 0, "members": [{"type": "char", "name": "c"}, {"type": "/a4", "name": "m"}]})" "\n"
                              R"({"op": "type_define", "kind": "struct", "path": "/natural", "packing": 0, "members": [{"type": "char", "name": "c"}, {"type": "int", "name": "i"}]})" "\n"
                              R"({"op": "type_define", "kind": "struct", "path": "/holder2", "packing": 0, "members": [{"type": "char", "name": "c"}, {"type": "/a4", "name": "m"}, {"type": "int", "name": "i"}]})" "\n");
  REQUIRE(a.failed.empty());
  const auto exported = [&](const std::string& prefix) -> Result<std::string> {
    std::map<std::int64_t, edit::DataTypePtr> made;
    edit::CHeaderOptions options;
    options.compilable = true;
    options.reserved_prefix = prefix;
    options.guard = "types.h";
    auto text = edit::write_c_header(*a.editor, [&]() -> Result<std::vector<edit::DataTypePtr>> {
      std::vector<edit::DataTypePtr> out;
      for (const std::int64_t id : edit::tree_order(a.editor->types())) {
        auto t = edit::archive_type(a.editor->types(), id, made);
        if (!t) return std::unexpected(t.error());
        out.push_back(*t);
      }
      return out;
    }, options);
    edit::release_archive_types(made);
    return text;
  };
  const auto has = [](const std::string& text, const std::string& part) {
    INFO(text);
    CHECK_MESSAGE(text.find(part) != std::string::npos, part);
  };
  auto text = exported("g");
  REQUIRE(text);
  has(*text, "#ifndef TYPES_H\n#define TYPES_H\n");
  // __x and _X anywhere, _x at file scope, given the prefix; _x a member keeps.
  has(*text, "struct g__fsid_t {\n    int g__val;\n    int _lower;\n};\n");
  has(*text, "    g__WORDSIZE = 64");
  has(*text, "    g_FEATURES_H = 1");
  has(*text, "    plain = 2");
  // Any arguments: C23's (...), C before it's ().
  has(*text, "#define GERYON_ANY_ARGUMENTS ...\n#else\n#define GERYON_ANY_ARGUMENTS\n#endif\n");
  has(*text, "typedef int any(GERYON_ANY_ARGUMENTS);\n");
  // No elements: C's incomplete array.
  has(*text, "typedef char none[];\n");
  // Packing 1 with a minimum alignment of 4, which #pragma pack would cap: laid out by its offsets.
  has(*text, "#pragma pack(push, 1)\nstruct a4 {\n    short x;\n    char y;\n    uint8_t _pad_0x3[1];\n};\n#pragma pack(pop)\n");
  // Holding it, which C would align as 1: laid out by its offsets too.
  has(*text, "#pragma pack(push, 1)\nstruct holder {\n    char c;\n    uint8_t _pad_0x1[3];\n    struct a4 m;\n};\n#pragma pack(pop)\n");
  // Aligned as 4 by its int, but its a4 isn't where C would put it.
  has(*text, "#pragma pack(push, 1)\nstruct holder2 {\n    char c;\n    uint8_t _pad_0x1[3];\n    struct a4 m;\n    int i;\n};\n#pragma pack(pop)\n");
  // What C lays out as the program does stays C's own.
  has(*text, "\n\nstruct natural {\n    char c;\n    int i;\n};\n");
  has(*text, "_Static_assert(sizeof(struct a4) == 4, ");
  has(*text, "_Static_assert(offsetof(struct holder, m) == 4, ");
  CHECK(text->find("_Alignas") == std::string::npos);
  // No prefix: the names as they are.
  auto kept = exported("");
  REQUIRE(kept);
  has(*kept, "struct __fsid_t {\n    int __val;\n");
  has(*kept, "    __WORDSIZE = 64");
  // A prefix that would leave them the implementation's, or isn't an identifier's: refused.
  CHECK_FALSE(exported("_x"));
  CHECK_FALSE(exported("a-b"));
}

TEST_CASE("the Data Type Preview reads each row's type at an address, its members at their own offsets") {
  Copy copy;
  if (!copy.open()) return;
  // Somewhere initialized, not code, with nothing defined yet.
  std::optional<program::Address> where;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!b.initialized() || (b.flags & program::MemoryBlock::Execute) != 0 || b.length < 32) continue;
    bool clear = true;
    for (std::uint64_t o = 0; o < 24 && clear; ++o) clear = !copy.model->defined_unit({b.start.space, b.start.offset + o});
    if (clear) {
      where = b.start;
      break;
    }
  }
  if (!where) return;
  const program::Address at = *where;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // 78 56 34 12, then 11 22 33 44 55 66, then "hi".
  REQUIRE(applier.apply(item("write_bytes", {{"address", text(at.str())}, {"hex", Value::bytes({0x78, 0x56, 0x34, 0x12, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 'h', 'i', 0})}})));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/inner")}, {"packing", Value::integer(1)},
                                             {"members", Value::list({Value::object({{"type", text("byte")}, {"name", text("a")}}),
                                                                      Value::object({{"type", text("byte")}, {"name", text("b")}})})}})));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/mid")}, {"packing", Value::integer(1)},
                                             {"members", Value::list({Value::object({{"type", text("byte")}, {"name", text("pad")}}),
                                                                      Value::object({{"type", text("/inner")}, {"name", text("in")}})})}})));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/outer")}, {"packing", Value::integer(1)},
                                             {"members", Value::list({Value::object({{"type", text("dword")}, {"name", text("x")}}),
                                                                      Value::object({{"type", text("/mid")}, {"name", text("m")}})})}})));
  REQUIRE(applier.apply(item("type_function_signature", {{"name", text("fn")}, {"return", text("int")}, {"params", Value::list({})}})));
  auto made = edit::ValuePreview::make(*copy.editor);
  REQUIRE(made);
  edit::ValuePreview& preview = **made;
  const bool big = copy.program->language().endian == "big";
  const auto row = [](std::string from, std::string type) {
    edit::PreviewRow r;
    r.from = std::move(from);
    r.type = std::move(type);
    return r;
  };
  const auto read = [&](const edit::PreviewRow& r, const program::DataTypeManager* source = nullptr) {
    auto id = preview.resolve(r, source);
    REQUIRE_MESSAGE(id, (id ? "" : id.error().message));
    return preview.read(*id, r, at, 150, 64);
  };
  // A built-in, as the listing shows it, in the program's byte order.
  const edit::PreviewValue dword = read(row("builtin", "dword"));
  CHECK(dword.name == "dword");
  CHECK(dword.value == (big ? "78563412h" : "12345678h"));
  CHECK(dword.bytes == std::vector<std::uint8_t>{0x78, 0x56, 0x34, 0x12});
  // A row's own settings, said in its name.
  edit::PreviewRow swapped = row("builtin", "dword");
  swapped.settings["endian"] = std::int64_t{big ? 1 : 2};
  const edit::PreviewValue other = read(swapped);
  CHECK(other.value == (big ? "12345678h" : "78563412h"));
  CHECK(other.name == (big ? "dword (little)" : "dword (big)"));
  // A string, read to its end.
  const edit::PreviewValue str = [&] {
    auto id = preview.resolve(row("builtin", "string"), nullptr);
    REQUIRE(id);
    return preview.read(*id, row("builtin", "string"), {at.space, at.offset + 10}, 150, 64);
  }();
  CHECK(str.value == "\"hi\"");
  CHECK(str.length == 3);
  // An array: its elements.
  const edit::PreviewValue bytes = read(row("builtin", "byte[3]"));
  REQUIRE(bytes.members.size() == 3);
  CHECK(bytes.members[2].offset == 2);
  CHECK(bytes.members[2].value == "34h");
  CHECK(bytes.value == "{78h, 56h, 34h}");
  // A program's structure, cloned in, each member at its own offset two levels down
  // (Ghidra adds only the parent's).
  const edit::PreviewValue outer = read(row("program", "/outer"), &copy.model->types());
  REQUIRE(outer.members.size() == 2);
  REQUIRE(outer.members[1].members.size() == 2);
  const edit::PreviewValue& in = outer.members[1].members[1];
  CHECK(in.name == "in");
  CHECK(in.offset == 5);
  REQUIRE(in.members.size() == 2);
  CHECK(in.members[1].offset == 6);
  CHECK(in.members[1].value == "33h");
  CHECK(outer.members[1].value == "{11h, {22h, 33h}}");
  // Refused as Ghidra refuses them.
  auto fn = preview.resolve(row("program", "/fn"), &copy.model->types());
  REQUIRE_FALSE(fn);
  CHECK(fn.error().message == "Function definition data types do not support previewing.");
  CHECK_FALSE(preview.resolve(row("program", "/nothing"), &copy.model->types()));
  // Kept as JSON.
  auto back = edit::PreviewRow::from_json(swapped.to_json());
  REQUIRE(back);
  CHECK(*back == swapped);
  CHECK(edit::default_preview_rows().size() == 9);
}

TEST_CASE("Auto Create Structure isolates the cursor's merge group and names itself as Ghidra's action does (splitOutMergeGroup)") {
  // A local in two merge groups: the cursor's group alone is traced.
  decomp::HighTree tree;
  for (int i = 0; i < 4; ++i) {
    decomp::HighVarnode v;
    v.group = i < 2 ? 0 : 1;
    v.high = 0;
    tree.varnodes.push_back(v);
  }
  decomp::HighVariable h;
  h.kind = decomp::HighVariable::Kind::Local;
  h.representative = 0;
  h.instances = {0, 1, 2, 3};
  tree.variables.push_back(h);
  auto other = edit::variable_at_varnode(tree, 2);
  REQUIRE(other);
  CHECK(other->instances == std::vector<int>{2, 3});
  CHECK(other->representative == 2);  // a group without the representative: the use is it
  auto same = edit::variable_at_varnode(tree, 1);
  REQUIRE(same);
  CHECK(same->instances == std::vector<int>{0, 1});
  CHECK(same->representative == 0);
  // A parameter whose representative is in the group is left whole.
  tree.variables[0].kind = decomp::HighVariable::Kind::Param;
  auto param = edit::variable_at_varnode(tree, 1);
  REQUIRE(param);
  CHECK(param->instances.size() == 4);
  // Speculatively merged and no local: refused.
  tree.variables[0].kind = decomp::HighVariable::Kind::Global;
  CHECK_FALSE(edit::variable_at_varnode(tree, 2));
  // One group: the variable as it is.
  for (decomp::HighVarnode& v : tree.varnodes) v.group = 0;
  auto whole = edit::variable_at_varnode(tree, 3);
  REQUIRE(whole);
  CHECK(whole->instances.size() == 4);

  // adjustCreateStructureMenuText: a pointer to a structure, through typedefs, is filled in.
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "x"}]})" "\n"
                              R"({"op": "type_define", "kind": "typedef", "path": "/ps", "type": "/s *"})" "\n"
                              R"({"op": "type_define", "kind": "typedef", "path": "/ts", "type": "/s"})" "\n");
  REQUIRE(a.failed.empty());
  edit::Editor& ed = *a.editor;
  const std::int64_t s_id = ed.types().listed_named("/s")->id;
  const std::int64_t ps = ed.types().listed_named("/ps")->id;
  const std::int64_t ts = ed.types().listed_named("/ts")->id;
  CHECK(edit::structure_for_extending(ed, edit::TypeSpec::pointer(edit::TypeSpec::stored(s_id))) == s_id);
  CHECK(edit::structure_for_extending(ed, edit::TypeSpec::stored(ps)) == s_id);
  CHECK(edit::structure_for_extending(ed, edit::TypeSpec::pointer(edit::TypeSpec::stored(ts))) == s_id);
  CHECK(edit::structure_for_extending(ed, edit::TypeSpec::stored(s_id)) == 0);  // the structure itself isn't
  CHECK(edit::structure_for_extending(ed, edit::TypeSpec::pointer(edit::TypeSpec::pointer(edit::TypeSpec::stored(s_id)))) == 0);
  CHECK(edit::auto_structure_title(ed, edit::TypeSpec::stored(ps), false) == "Auto Fill in Structure");
  CHECK(edit::auto_structure_title(ed, edit::TypeSpec::stored(ps), true) == "Auto Fill in Class Structure");
  CHECK(edit::auto_structure_title(ed, edit::TypeSpec::pointer(edit::TypeSpec::stored(0)), false) == "Auto Create Structure");
  CHECK(edit::auto_structure_title(ed, edit::TypeSpec::pointer(edit::TypeSpec::stored(0)), true) == "Auto Create Class Structure");
}

TEST_CASE("the evidence view reads accesses against a layout: members, conflicts, suggested fields and an enum's new values") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/s", "members": [{"type": "int", "name": "a", "offset": 0}, {"type": "float", "name": "f", "offset": 4}, {"type": "int", "name": "c", "offset": 16}]})" "\n"
                              R"({"op": "type_define", "kind": "struct", "path": "/outer", "members": [{"type": "int", "name": "x", "offset": 0}, {"type": "/s", "name": "in", "offset": 4}]})" "\n"
                              R"({"op": "type_define", "kind": "typedef", "path": "/ps", "type": "/s *"})" "\n"
                              R"({"op": "type_define", "kind": "typedef", "path": "/ts", "type": "/s"})" "\n"
                              R"({"op": "type_resolve", "type": "/s[3]"})" "\n"
                              R"({"op": "type_define", "kind": "union", "path": "/u", "members": [{"type": "int", "name": "i"}, {"type": "float", "name": "g"}]})" "\n"
                              R"({"op": "type_define", "kind": "enum", "path": "/e", "length": 4, "values": [{"name": "A", "value": 0}, {"name": "B", "value": 1}, {"name": "C", "value": 2}]})" "\n");
  for (const auto& [item, why] : a.failed) INFO(item << ": " << why);
  REQUIRE_MESSAGE(a.failed.empty(), (a.failed.empty() ? std::string() : a.failed.begin()->second));
  edit::Editor& ed = *a.editor;
  const program::DataTypeManager& types = ed.types();
  const std::int64_t s = types.listed_named("/s")->id, outer = types.listed_named("/outer")->id, ts = types.listed_named("/ts")->id;
  const std::int64_t ps = types.listed_named("/ps")->id, array = types.listed_named("/s[3]")->id;
  // buildTypeLineage: what's built on it, those holding a copy of it apart.
  const edit::TypeLineage lineage = edit::type_lineage(types, s);
  CHECK(lineage.contains(outer));
  CHECK(lineage.contains(ts));
  CHECK(lineage.contains(ps));
  CHECK(lineage.contains(array));
  CHECK(lineage.containers.contains(outer));
  CHECK(lineage.containers.contains(array));
  CHECK(lineage.containers.contains(ts));
  CHECK_FALSE(lineage.containers.contains(ps));  // a pointer to it holds none of it
  // An offset into a holder, as an offset into the copy it's in.
  CHECK(edit::offset_in_type(types, outer, s, 4 + 8) == std::optional<std::int64_t>(8));
  CHECK(edit::offset_in_type(types, outer, s, 2) == std::nullopt);  // in x, not in the copy
  CHECK(edit::offset_in_type(types, array, s, 20 * 2 + 16) == std::optional<std::int64_t>(16));
  CHECK(edit::offset_in_type(types, ts, s, 4) == std::optional<std::int64_t>(4));

  const auto spec = [&](const char* t) {
    auto r = ed.parse_type(t);
    REQUIRE(r);
    return *r;
  };
  const program::Address f1{nullptr, 0x1000}, f2{nullptr, 0x2000};
  const auto access = [&](edit::TypeAccess::Kind kind, std::int64_t offset, int size, std::optional<edit::TypeSpec> type, program::Address function) {
    edit::TypeAccess x;
    x.kind = kind;
    x.offset = offset;
    x.size = size;
    x.type = std::move(type);
    x.function = function;
    return x;
  };
  using K = edit::TypeAccess::Kind;
  const std::vector<edit::TypeAccess> accesses = {
      access(K::Read, 0, 4, spec("int"), f1),     // a: fine
      access(K::Read, 4, 4, spec("int"), f1),     // f read as an integer: another kind
      access(K::Read, 0, 8, spec("long"), f1),    // a and f at once: straddles
      access(K::Read, 8, 4, spec("int"), f1),     // the undefined bytes, three times, in two functions
      access(K::Write, 8, 4, spec("int"), f2),
      access(K::Read, 8, 2, spec("short"), f2),
      access(K::Read, 12, 2, spec("short"), f1),  // and another field after it
      access(K::Read, 18, 4, spec("int"), f1),    // past the end
      access(K::Read, 0, 1, spec("char"), f1),    // smaller than a: listed, not flagged
  };
  const edit::EvidenceReading r = edit::read_evidence(ed, types, s, accesses, edit::ConflictOptions{});
  REQUIRE(r.verdicts.size() == accesses.size());
  CHECK(r.verdicts[0].component == 0);
  CHECK_FALSE(r.verdicts[0].conflicts());
  CHECK(r.verdicts[1].component == 1);
  CHECK(r.verdicts[1].kind_differs);
  CHECK(r.verdicts[2].straddles);
  CHECK(r.verdicts[3].component == -1);
  CHECK_FALSE(r.verdicts[3].conflicts());
  CHECK(r.verdicts[7].past_end);
  CHECK_FALSE(r.verdicts[8].conflicts());
  // Settled as NoisyStructureBuilder settles them, each with what else was seen there.
  REQUIRE(r.suggestions.size() == 2);
  CHECK(r.suggestions[0].offset == 8);
  CHECK(ed.type_text(r.suggestions[0].type) == "int");
  CHECK(r.suggestions[0].length == 4);
  CHECK(r.suggestions[0].reads == 2);
  CHECK(r.suggestions[0].writes == 1);
  CHECK(r.suggestions[0].functions.size() == 2);
  REQUIRE(r.suggestions[0].shapes.size() == 2);
  CHECK(r.suggestions[0].shapes[0].count == 2);  // int, the most seen
  CHECK(r.suggestions[1].offset == 12);
  CHECK(ed.type_text(r.suggestions[1].type) == "short");
  // Each flag a setting.
  edit::ConflictOptions none;
  none.straddling = none.past_end = none.kind = false;
  const edit::EvidenceReading quiet = edit::read_evidence(ed, types, s, accesses, none);
  CHECK(std::ranges::none_of(quiet.verdicts, [](const edit::AccessVerdict& v) { return v.conflicts(); }));

  // A union: by the member the decompiler chose, else by size.
  const std::int64_t u = types.listed_named("/u")->id;
  edit::TypeAccess chosen = access(K::Read, 0, 4, spec("float"), f1);
  chosen.member = types.find(u)->components[1].ordinal;
  const edit::EvidenceReading ur = edit::read_evidence(ed, types, u, {chosen, access(K::Read, 0, 4, spec("int"), f1), access(K::Read, 0, 2, spec("short"), f1)}, edit::ConflictOptions{});
  CHECK(ur.verdicts[0].component == 1);
  CHECK(ur.verdicts[1].component == 0);
  CHECK(ur.verdicts[2].no_member);

  // An enum: the values seen that it doesn't have.
  edit::TypeAccess two = access(K::Compare, 0, 4, std::nullopt, f1);
  two.value = 2;
  edit::TypeAccess five = access(K::Assign, 0, 4, std::nullopt, f1);
  five.value = 5;
  edit::TypeAccess five_again = five;
  five_again.function = f2;
  edit::TypeAccess seven = access(K::Case, 0, 4, std::nullopt, f2);
  seven.value = 7;
  const std::vector<edit::EnumSuggestion> seen = edit::enum_values_seen({0, 1, 2}, 4, {two, five, five_again, seven});
  REQUIRE(seen.size() == 2);
  CHECK(seen[0].value == 5);
  CHECK(seen[0].uses == 2);
  CHECK(seen[0].functions.size() == 2);
  CHECK(seen[1].value == 7);
  const std::int64_t e = types.listed_named("/e")->id;
  CHECK(edit::read_evidence(ed, types, e, {two, five, seven}, edit::ConflictOptions{}).enum_values.size() == 2);
  // A value wider than the enum, as its bytes: -1 is 0xffffffff in four bytes.
  edit::TypeAccess minus = access(K::Assign, 0, 4, std::nullopt, f1);
  minus.value = -1;
  CHECK(edit::enum_values_seen({0xffffffff}, 4, {minus}).empty());
}

TEST_CASE("a type applied to a member of structure or union data changes the structure or union (CreateDataInStructureCmd)") {
  Copy copy;
  if (!copy.open()) return;
  // Somewhere initialized, not code, with nothing defined yet.
  std::optional<program::Address> where;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!b.initialized() || (b.flags & program::MemoryBlock::Execute) != 0 || b.length < 64) continue;
    bool clear = true;
    for (std::uint64_t o = 0; o < 40 && clear; ++o) clear = !copy.model->defined_unit({b.start.space, b.start.offset + o});
    if (clear) {
      where = b.start;
      break;
    }
  }
  if (!where) return;
  const program::Address at = *where, later{at.space, at.offset + 16};
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/s")},
                                             {"members", Value::list({Value::object({{"type", text("byte")}, {"name", text("a")}, {"offset", Value::integer(0)}}),
                                                                      Value::object({{"type", text("byte")}, {"name", text("b")}, {"offset", Value::integer(1)}}),
                                                                      Value::object({{"type", text("byte")}, {"name", text("z")}, {"offset", Value::integer(11)}})})}})));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("union")}, {"path", text("/u")},
                                             {"members", Value::list({Value::object({{"type", text("byte")}, {"name", text("x")}, {"comment", text("kept")}}),
                                                                      Value::object({{"type", text("word")}, {"name", text("y")}})})}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(at.str())}, {"type", text("/s")}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(later.str())}, {"type", text("/u")}})));
  const auto member = [&](const char* path, int offset) -> const program::TypeComponent* {
    const program::DataTypeRecord* r = copy.editor->types().listed_named(path);
    REQUIRE(r != nullptr);
    for (const program::TypeComponent& c : r->components) {
      if (c.offset == offset) return &c;
    }
    return nullptr;
  };
  const auto apply_in = [&](program::Address top, std::vector<std::int64_t> path, const char* type, std::optional<int> length = std::nullopt) {
    std::vector<Value> p;
    for (const std::int64_t i : path) p.push_back(Value::integer(i));
    Value::Object f{{"address", text(top.str())}, {"path", Value::list(p)}, {"type", text(type)}};
    if (length) f.emplace_back("length", Value::integer(*length));
    return applier.apply(item("create_data_in_structure", std::move(f)));
  };
  // b, a byte followed by undefined bytes, replaced by a dword: Structure.replace, its name gone.
  REQUIRE(apply_in(at, {1}, "dword"));
  REQUIRE(member("/s", 1) != nullptr);
  CHECK(copy.editor->types().name(member("/s", 1)->type) == "dword");
  CHECK_FALSE(member("/s", 1)->name.has_value());
  // undefined clears a.
  REQUIRE(apply_in(at, {0}, "undefined"));
  CHECK(member("/s", 0) == nullptr);
  // Ordinals now: 0 an undefined byte, 1 the dword, 2 to 7 the undefined bytes at 5 to 10, 8 z.
  // Over a range of undefined bytes, the type as many times as it fits (the background command).
  REQUIRE(apply_in(at, {2}, "word", 4));
  CHECK(member("/s", 5) != nullptr);
  CHECK(member("/s", 7) != nullptr);
  // Ordinals now: 2 and 3 the words, 4 and 5 the bytes at 9 and 10, 6 z.
  // A string isn't laid in a structure one member at a time.
  auto refused = apply_in(at, {4}, "string");
  REQUIRE_FALSE(refused);
  CHECK(refused.error().message.ends_with("Dynamically sized data-type not allowed: string"));
  // A union's member put in its place, its name and comment kept.
  REQUIRE(apply_in(later, {0}, "word"));
  const program::DataTypeRecord* u = copy.editor->types().listed_named("/u");
  REQUIRE(u != nullptr);
  REQUIRE(u->components.size() == 2);
  CHECK(copy.editor->types().name(u->components[0].type) == "word");
  CHECK(u->components[0].name == std::optional<std::string>("x"));
  CHECK(u->components[0].comment == std::optional<std::string>("kept"));
  // A range in a union isn't taken.
  CHECK_FALSE(apply_in(later, {0}, "byte", 2));
  // A type that can't be placed once over the range leaves the structure as it was (Ghidra
  // clears the range first and keeps it cleared).
  const auto members = [&] { return copy.editor->types().listed_named("/s")->components.size(); };
  const std::size_t before = members();
  auto tight = apply_in(at, {2}, "qword", 3);
  REQUIRE_FALSE(tight);
  CHECK(tight.error().message.ends_with("Not enough space"));
  CHECK(members() == before);
  CHECK(member("/s", 5) != nullptr);
  // The structure grown past the data after it: its data, measured again (a type change
  // refreshes DataDB) and cut short there, has no members to apply to (DataDB.getNumComponents).
  REQUIRE(apply_in(at, {6}, "qword"));  // z, the last, replaced by a qword: the structure grows
  CHECK(copy.editor->types().length(copy.editor->types().listed_named("/s")->id) == 19);
  const program::DefinedData* cut = copy.model->defined_data_containing(at);
  REQUIRE(cut != nullptr);
  CHECK(cut->length == 16);
  CHECK_FALSE(apply_in(at, {1}, "byte"));
}

TEST_CASE("a union's member settings are found by its members, not the record's count (UnionDB.getNumComponents)") {
  // pthread_rwlock_t, taken from generic_clib_64 by analysis: its record counts no components.
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O2g-static/hello")) return;
  const program::DataTypeRecord* u = copy.editor->types().listed_named("/pthreadtypes.h/pthread_rwlock_t");
  if (u == nullptr) return;
  REQUIRE(u->is_union);
  REQUIRE(u->components.size() == 3);
  const std::int64_t id = u->id;  // the manager is read again after an edit
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  auto set = applier.apply(item("type_setting", {{"type", text("/pthreadtypes.h/pthread_rwlock_t")}, {"ordinal", Value::integer(2)}, {"name", text("format")}, {"value", Value::integer(2)}}));
  REQUIRE_MESSAGE(set, (set ? "" : set.error().message));
  auto all = copy.editor->member_settings(id);
  REQUIRE(all);
  REQUIRE(all->size() == 3);
  CHECK((*all)[2].count("format") == 1);
}

TEST_CASE("an edit of a stored structure keeps the records, and default settings, of the members it leaves (StructureDB)") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/kept")},
                                             {"members", Value::list({Value::object({{"type", text("byte")}, {"name", text("a")}, {"offset", Value::integer(0)}}),
                                                                      Value::object({{"type", text("byte")}, {"name", text("b")}, {"offset", Value::integer(1)}}),
                                                                      Value::object({{"type", text("byte")}, {"name", text("c")}, {"offset", Value::integer(4)}})})}})));
  const std::int64_t id = copy.editor->types().listed_named("/kept")->id;
  const auto settings_of = [&](const std::string& member) -> std::map<std::string, edit::Editor::SettingValue> {
    auto all = copy.editor->member_settings(id);
    REQUIRE(all);
    const program::DataTypeRecord* r = copy.editor->types().find(id);
    REQUIRE(r != nullptr);
    std::vector<const program::TypeComponent*> by_ordinal;
    for (const program::TypeComponent& c : r->components) by_ordinal.push_back(&c);
    std::ranges::sort(by_ordinal, {}, &program::TypeComponent::ordinal);
    for (std::size_t i = 0; i < by_ordinal.size() && i < all->size(); ++i) {
      if (by_ordinal[i]->name == member) return (*all)[i];
    }
    return {};
  };
  REQUIRE(applier.apply(item("type_setting", {{"type", text("/kept")}, {"ordinal", Value::integer(1)}, {"name", text("format")}, {"value", Value::integer(2)}})));
  REQUIRE(applier.apply(item("type_setting", {{"type", text("/kept")}, {"ordinal", Value::integer(4)}, {"name", text("format")}, {"value", Value::integer(3)}})));
  CHECK(settings_of("b").count("format") == 1);
  // a cleared: b and c keep theirs.
  REQUIRE(applier.apply(item("type_member_clear", {{"type", text("/kept")}, {"ordinal", Value::integer(0)}})));
  CHECK(settings_of("b").count("format") == 1);
  CHECK(settings_of("c").count("format") == 1);
  // c replaced by a word (a new member, as StructureDB.replace makes one): its own go, b's stay.
  REQUIRE(applier.apply(item("type_member_replace", {{"type", text("/kept")}, {"ordinal", Value::integer(4)}, {"member", text("word")}})));
  CHECK(settings_of("b").count("format") == 1);
  const program::DataTypeRecord* r = copy.editor->types().find(id);
  REQUIRE(r != nullptr);
  for (const program::TypeComponent& c : r->components) {
    if (c.offset == 4) CHECK(settings_of(c.name.value_or("")).empty());
  }
}

TEST_CASE("a function signature with a void parameter is refused before its rename is tried (ParameterDefinitionImpl)") {
  ArchiveRun a = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/net/ip/record_3", "members": [{"type": "int", "name": "x"}]})" "\n"
                              R"({"op": "type_function_signature", "return": "ulong", "params": [{"type": "qword", "name": "a0"}], "convention": "unknown", "category": "/net/ip", "name": "fn2"})" "\n");
  REQUIRE(a.failed.empty());
  CHECK_FALSE(apply_more(a, R"({"op": "type_function_signature", "return": "bool", "params": [{"type": "void"}, {"type": "int", "name": "p"}], "convention": "unknown", "type": "/net/ip/fn2", "name": "record_3"})" "\n"));
}

// The Duplicates view and rename across copies.

TEST_CASE("a type's copies are its .conflict names of its kind, and by a setting its name elsewhere") {
  ArchiveRun run = archive_with(R"({"op": "type_define", "kind": "struct", "path": "/T/S", "members": [{"type": "int", "name": "a"}, {"type": "int", "name": "b"}]}
{"op": "type_define", "kind": "struct", "path": "/T/S", "members": [{"type": "int"}, {"type": "int", "name": "b", "comment": "the second"}]}
{"op": "type_define", "kind": "struct", "path": "/T/X", "members": [{"type": "int", "name": "a"}, {"type": "int", "name": "b"}]}
{"op": "type_rename", "type": "/T/X", "name": "S.conflict1"}
{"op": "type_define", "kind": "typedef", "path": "/T/S.conflict2", "type": "int"}
{"op": "type_define", "kind": "struct", "path": "/U/S", "members": [{"type": "short"}]})");
  REQUIRE(run.failed.empty());
  edit::Editor& ed = *run.editor;
  const program::DataTypeManager& types = ed.types();
  const auto id = [&](const std::string& path) {
    const program::DataTypeRecord* t = types.listed_named(path);
    REQUIRE_MESSAGE(t != nullptr, path);
    return t->id;
  };
  const auto paths = [&](const edit::DuplicateGroup& g) {
    std::vector<std::string> out;
    for (const std::int64_t t : g.types) out.push_back(types.path(t));
    return out;
  };
  // In its category: the plain one first; the typedef isn't a copy of a structure.
  auto found = edit::find_duplicates(ed, "/", false);
  REQUIRE(found);
  REQUIRE(found->size() == 1);
  CHECK((*found)[0].name == "S");
  CHECK(paths((*found)[0]) == std::vector<std::string>{"/T/S", "/T/S.conflict", "/T/S.conflict1"});
  CHECK((*found)[0].equivalent == std::vector<bool>{true, false, true});
  CHECK_FALSE((*found)[0].all_equivalent());
  // Across categories /U/S joins them; under /U alone there are none.
  auto across = edit::find_duplicates(ed, "/", true);
  REQUIRE(across);
  REQUIRE(across->size() == 1);
  CHECK(paths((*across)[0]) == std::vector<std::string>{"/T/S", "/U/S", "/T/S.conflict", "/T/S.conflict1"});
  auto under = edit::find_duplicates(ed, "/U", false);
  REQUIRE(under);
  CHECK(under->empty());
  // The one kept takes the others' names where it has none, and comments.
  auto take = edit::names_to_take(ed, id("/T/S.conflict"), {id("/T/S"), id("/T/S.conflict1")});
  REQUIRE(take);
  REQUIRE(take->size() == 1);
  CHECK((*take)[0].ordinal == 0);
  CHECK((*take)[0].name == std::optional<std::string>("a"));
  CHECK_FALSE((*take)[0].comment);
  auto back = edit::names_to_take(ed, id("/T/S"), {id("/T/S.conflict")});
  REQUIRE(back);
  REQUIRE(back->size() == 1);
  CHECK((*back)[0].ordinal == 1);
  CHECK_FALSE((*back)[0].name);
  CHECK((*back)[0].comment == std::optional<std::string>("the second"));
  // The plain name, when the merge frees it.
  CHECK(edit::plain_name_after_merge(types, id("/T/S.conflict"), {id("/T/S"), id("/T/S.conflict1")}) == std::optional<std::string>("S"));
  CHECK_FALSE(edit::plain_name_after_merge(types, id("/T/S.conflict"), {id("/T/S.conflict1")}));
  CHECK_FALSE(edit::plain_name_after_merge(types, id("/T/S"), {id("/T/S.conflict")}));
  // The copies of a type, and the same type by universal id.
  CHECK(edit::conflict_copies(types, id("/T/S")) == std::vector<std::int64_t>{id("/T/S.conflict"), id("/T/S.conflict1")});
  const program::DataTypeRecord* s = types.find(id("/T/S"));
  REQUIRE(s->universal_id != 0);
  CHECK(edit::same_type_in(types, s->universal_id, program::TypeKind::Composite) == std::optional<std::int64_t>(s->id));
  CHECK_FALSE(edit::same_type_in(types, s->universal_id, program::TypeKind::Typedef));
}

TEST_CASE("a property map Ghidra made but never filled takes its first value") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  const std::string map = "Registered Only";
  const auto value = [](db::FieldKind kind, std::int64_t integer, std::string bytes = {}) {
    db::Value v;
    v.kind = kind;
    v.integer = integer;
    v.bytes = std::move(bytes);
    return v;
  };
  // DBPropertyMapManager.createStringPropertyMap writes the Properties row at once; the map's
  // table is made at its first add.
  auto made = copy.editor->step("Register a map", [&]() -> Result<void> {
    db::Record row;
    row.key = value(db::FieldKind::String, 0, map);
    db::Value no_class;
    no_class.kind = db::FieldKind::String;
    no_class.null = true;
    row.values = {value(db::FieldKind::Byte, static_cast<int>(program::PropertyValue::String)), no_class, value(db::FieldKind::Int, 0)};
    return copy.editor->writer().put("Properties", row);
  });
  REQUIRE_MESSAGE(made, (made ? "" : made.error().to_string()));
  CHECK(copy.program->db().find_table("Property Map - " + map) == nullptr);
  const program::Address at = copy.program->blocks().front().start;
  program::PropertyValue kept;
  kept.map = map;
  kept.kind = program::PropertyValue::String;
  kept.text = "kept";
  auto put = copy.editor->step("Set a property", [&]() -> Result<void> { return copy.editor->set_property(at, kept); });
  REQUIRE_MESSAGE(put, (put ? "" : put.error().to_string()));
  auto got = copy.editor->property(at, map);
  REQUIRE(got);
  REQUIRE(got->has_value());
  CHECK((*got)->text == "kept");
  CHECK(copy.program->db().find_table("Property Map - " + map) != nullptr);
}

TEST_CASE("what another view of the program replaced is kept at this one's addresses (found by ASan)") {
  Copy copy;
  if (!copy.open()) return;
  // An analysis run's view has address spaces of its own, named as the program's: kept by its
  // pointers, the value made an address map segment of the run's space, gone with the run.
  const program::AddressSpace runs = *copy.program->addresses().default_space();
  const program::Address at = copy.program->blocks().front().start;
  const std::size_t segments = copy.program->address_map().bases().size();
  edit::Overwritten v;
  v.kind = "name";
  v.address = program::Address{&runs, at.offset};
  v.address_text = at.str();
  v.before = "before";
  v.after = "after";
  v.by = "PDB Universal";
  auto kept = copy.editor->step("Keep", [&]() -> Result<void> { return edit::keep_overwritten(*copy.editor, {v}, 0); });
  REQUIRE_MESSAGE(kept, (kept ? "" : kept.error().to_string()));
  CHECK(copy.program->address_map().bases().size() == segments);
  const std::vector<edit::Overwritten> read = edit::program_overwritten(*copy.program);
  REQUIRE(read.size() == 1);
  CHECK(read[0].address == at);
  CHECK(read[0].address.space == copy.program->addresses().default_space());
}

TEST_CASE("the processor context can't change under an instruction, as Ghidra's context lock refuses") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  copy.editor->use_model(copy.model.get());
  const program::Register* context = copy.model->instruction_reader().context_register();
  REQUIRE(context != nullptr);
  // A field of the context register (x86's longMode, addrsize …), and an ordinary register.
  const program::Register* field = nullptr;
  for (const program::Register& r : copy.program->registers().all()) {
    if (r.context && r.name != context->name && &copy.program->registers().base(r) == &copy.program->registers().base(*context)) field = &r;
  }
  REQUIRE(field != nullptr);
  const program::Function* main_function = nullptr;
  for (const program::Function& f : copy.model->functions().all()) {
    if (copy.model->is_instruction(f.entry)) main_function = &f;
  }
  REQUIRE(main_function != nullptr);
  const program::Address entry = main_function->entry;
  const auto set = [&](const std::string& name, program::Address first, program::Address last) {
    return copy.editor->step("Set Register Value", [&]() -> Result<void> { return copy.editor->set_register_value(name, first, last, 1); });
  };
  // Over an instruction, at its start or inside it: refused, with Ghidra's words.
  auto at_entry = set(field->name, entry, entry);
  REQUIRE_FALSE(at_entry);
  CHECK(at_entry.error().code == Errc::Locked);
  CHECK(at_entry.error().message == "Context register change conflicts with one or more instructions");
  const auto unit = copy.model->defined_unit(entry);
  REQUIRE(unit);
  if (unit->last > unit->first) CHECK_FALSE(set(field->name, program::Address{entry.space, entry.offset + 1}, unit->last));
  // Clearing it there is refused too (ProgramRegisterContextDB.remove).
  CHECK_FALSE(copy.editor->step("Clear Register Value", [&]() -> Result<void> { return copy.editor->set_register_value(field->name, entry, entry, std::nullopt); }));
  // Another register's value is no concern of the instructions'.
  CHECK(set("RAX", entry, entry));
  // Over data, or what nothing holds, the context may change.
  std::optional<program::Address> data;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if ((b.flags & program::MemoryBlock::Execute) == 0 && b.initialized() && b.start.space->type != program::SpaceType::Other && !copy.model->is_instruction(b.start)) {
      data = b.start;
      break;
    }
  }
  REQUIRE(data);
  CHECK(set(field->name, *data, *data));
}

TEST_CASE("a program saved with an older version of its language waits for Ghidra's upgrade, and a newer one is read-only") {
  // ProgramDB's open: LanguageVersionException.check. Xtensa's language is 4.1 in Ghidra 12.2 and
  // has no older descriptions: an older minor version is disassembled again as Ghidra upgrades it,
  // an older major one can't be translated, a newer one isn't opened.
  using Verdict = db::WriteGate::Verdict;
  const auto gate_with = [](std::optional<std::string> version) -> std::optional<db::WriteGate> {
    Copy copy;
    copy.prepare = [&](const std::filesystem::path& item) {
      auto w = db::Writer::open(item);
      REQUIRE(w);
      REQUIRE((*w)->begin());
      db::Record row;
      row.key.kind = db::FieldKind::String;
      row.key.bytes = "Language Version";
      if (version) {
        db::Value v;
        v.kind = db::FieldKind::String;
        v.bytes = *version;
        row.values = {v};
        REQUIRE((*w)->put("Program", row));
      } else {
        REQUIRE((*w)->erase("Program", row.key));
      }
      REQUIRE((*w)->commit("version"));
      REQUIRE((*w)->save(item));
    };
    if (!copy.open()) return std::nullopt;
    REQUIRE(copy.program->language_id() == "Xtensa:LE:32:default");
    return program::write_gate(copy.program->db(), copy.program->profile(), *copy.languages);
  };
  const auto current = gate_with("4.1");
  if (!current) return;
  CHECK(current->verdict == Verdict::Writable);
  const auto minor = gate_with("4.0");
  CHECK(minor->verdict == Verdict::NeedsUpgrade);
  CHECK(minor->reason == "it was saved with version 4.0 of Xtensa:LE:32:default, and Ghidra 12.2 has 4.1: Ghidra disassembles it again as it upgrades it");
  const auto major = gate_with("3.7");
  CHECK(major->verdict == Verdict::ReadOnly);
  CHECK(major->reason == "it was saved with version 3.7 of Xtensa:LE:32:default, and Ghidra 12.2 has no description of that version to translate it from");
  // None stored is 1.0.
  CHECK(gate_with(std::nullopt)->verdict == Verdict::ReadOnly);
  const auto newer = gate_with("4.2");
  CHECK(newer->verdict == Verdict::ReadOnly);
  CHECK(newer->reason == "it was saved with version 4.2 of Xtensa:LE:32:default, newer than Ghidra 12.2's 4.1");
  CHECK(gate_with("5.0")->verdict == Verdict::ReadOnly);
  // A minor version below zero is ignored.
  CHECK(gate_with("4.-1")->verdict == Verdict::Writable);
}

TEST_CASE("tree ops reach the tree they name, and the root's new name is the program's in every tree") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  const auto run = [&](std::vector<Item> items) {
    ChangeSet cs;
    cs.items = std::move(items);
    auto r = apply(target, cs);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  };
  const auto paths = [&](const std::string& tree) {
    std::vector<std::string> out;
    auto all = copy.program->tree_fragments();
    REQUIRE(all);
    for (const program::TreeFragment& f : *all) {
      if (f.tree == tree) out.push_back(f.path);
    }
    return out;
  };
  const auto has = [](const std::vector<std::string>& in, const std::string& path) { return std::ranges::find(in, path) != in.end(); };
  run({item("tree_create", {{"name", text("Second")}}), item("fragment_create", {{"name", text("mine")}, {"tree", text("Second")}}),
       item("module_create", {{"name", text("Holder")}, {"tree", text("Second")}})});
  // A rename and a move in the second tree reach it, not the default one.
  run({item("group_rename", {{"name", text("mine")}, {"new_name", text("ours")}, {"tree", text("Second")}}),
       item("group_reparent", {{"name", text("ours")}, {"to", text("Holder")}, {"tree", text("Second")}})});
  CHECK(has(paths("Second"), "/Holder/ours"));
  CHECK_FALSE(has(paths("Second"), "/mine"));
  CHECK_FALSE(has(paths("Program Tree"), "/Holder/ours"));
  // The root's name is the program's: renamed in one tree, it's renamed in all, and stored.
  const std::string old_name = copy.program->name();
  run({item("group_rename", {{"name", text(old_name)}, {"new_name", text("renamed")}, {"tree", text("Second")}})});
  CHECK(copy.program->name() == "renamed");
  std::vector<std::int64_t> trees;
  REQUIRE(copy.editor->writer().scan("Trees", [&](const db::Record& r) {
    trees.push_back(r.key.integer);
    return true;
  }));
  REQUIRE(trees.size() >= 2);
  for (const std::int64_t tree : trees) {
    auto root = copy.editor->writer().get("Module Table" + std::to_string(tree), db::Value{.kind = db::FieldKind::Long, .integer = 0});
    REQUIRE(root);
    REQUIRE(root->has_value());
    CHECK((**root).values[0].bytes == "renamed");
  }
  auto stored = copy.editor->writer().get("Program", db::Value{.kind = db::FieldKind::String, .bytes = "Program Name"});
  REQUIRE(stored);
  REQUIRE(stored->has_value());
  CHECK((**stored).values[0].bytes == "renamed");
  // Undo brings the old name back, in memory too.
  REQUIRE(copy.editor->undo());
  CHECK(copy.program->name() == old_name);
}

TEST_CASE("tree folders are commented, reordered, removed and merged, and trees renamed, as ModuleDB does") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  const auto run = [&](std::vector<Item> items) {
    ChangeSet cs;
    cs.items = std::move(items);
    auto r = apply(target, cs);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  };
  const auto refused = [&](Item one) {
    ChangeSet cs;
    cs.items = {std::move(one)};
    return !apply(target, cs);
  };
  const auto tree = [&](const std::string& name) {
    auto all = copy.program->program_trees();
    REQUIRE(all);
    for (program::ProgramTree& t : *all) {
      if (t.name == name) return t;
    }
    FAIL("no tree " << name);
    return program::ProgramTree{};
  };
  const auto id_of = [](const program::ProgramTree& t, const std::string& name) -> std::int64_t {
    for (const auto& [id, n] : t.modules) {
      if (n == name) return id;
    }
    for (const auto& [id, n] : t.fragments) {
      if (n == name) return -id;
    }
    return 0;
  };
  const auto names = [](const program::ProgramTree& t, std::int64_t module) {
    std::vector<std::string> out;
    if (auto it = t.children.find(module); it != t.children.end()) {
      for (const std::int64_t c : it->second) out.push_back(c < 0 ? t.fragments.at(-c) : t.modules.at(c));
    }
    return out;
  };
  const std::string pt = "Program Tree";
  const auto in_tree = [&](std::string name, Value::Object fields) {
    fields.emplace_back("tree", text(pt));
    return item(std::move(name), std::move(fields));
  };
  run({in_tree("module_create", {{"name", text("Outer")}}), in_tree("module_create", {{"name", text("Inner")}, {"parent", text("Outer")}}),
       in_tree("fragment_create", {{"name", text("f1")}, {"module", text("Inner")}}), in_tree("fragment_create", {{"name", text("f2")}, {"module", text("Outer")}})});
  program::ProgramTree t = tree(pt);
  const std::int64_t outer = id_of(t, "Outer");
  CHECK(names(t, outer) == std::vector<std::string>{"Inner", "f2"});
  // A comment on a folder and on a fragment, each a change to the tree; the same comment again isn't.
  std::int64_t before = t.modification;
  run({in_tree("group_comment", {{"name", text("Outer")}, {"comment", text("about")}}), in_tree("group_comment", {{"name", text("f1")}, {"comment", text("")}})});
  t = tree(pt);
  CHECK(t.comments.at(outer) == "about");
  CHECK(t.comments.at(id_of(t, "f1")) == "");
  CHECK(t.modification == before + 2);
  before = t.modification;
  run({in_tree("group_comment", {{"name", text("Outer")}, {"comment", text("about")}})});
  CHECK(tree(pt).modification == before);
  run({in_tree("group_comment", {{"name", text("f1")}})});
  CHECK_FALSE(tree(pt).comments.contains(id_of(tree(pt), "f1")));
  // moveChild: f2 to the front; past the end is refused.
  run({in_tree("group_move", {{"name", text("f2")}, {"index", Value::integer(0)}, {"parent", text("Outer")}})});
  CHECK(names(tree(pt), outer) == std::vector<std::string>{"f2", "Inner"});
  CHECK(refused(in_tree("group_move", {{"name", text("f2")}, {"index", Value::integer(2)}, {"parent", text("Outer")}})));
  // A folder with children leaves its last parent only once empty; an empty one goes with it.
  CHECK(refused(in_tree("group_remove", {{"name", text("Outer")}})));
  run({in_tree("module_create", {{"name", text("Empty")}}), in_tree("group_remove", {{"name", text("Empty")}})});
  t = tree(pt);
  CHECK(id_of(t, "Empty") == 0);
  // Merge with Parent: Inner's f1 goes to Outer's end, and Inner is gone; counts and order follow.
  run({in_tree("group_merge", {{"name", text("Inner")}, {"parent", text("Outer")}})});
  t = tree(pt);
  CHECK(id_of(t, "Inner") == 0);
  CHECK(names(t, outer) == std::vector<std::string>{"f2", "f1"});
  CHECK(t.child_counts.at(outer) == 2);
  // A folder can be merged only into a parent of it.
  run({in_tree("module_create", {{"name", text("Away")}})});
  CHECK(refused(in_tree("group_merge", {{"name", text("Away")}, {"parent", text("Outer")}})));
  // A tree renamed keeps its modification number; a name taken is refused.
  before = tree(pt).modification;
  run({item("tree_create", {{"name", text("Second")}})});
  CHECK(refused(item("tree_rename", {{"name", text(pt)}, {"new_name", text("Second")}})));
  run({item("tree_rename", {{"name", text(pt)}, {"new_name", text("Main")}})});
  CHECK(tree("Main").modification == before);
  CHECK(names(tree("Main"), outer) == std::vector<std::string>{"f2", "f1"});
  // A tree renamed, then removed, is gone.
  run({item("tree_rename", {{"name", text("Second")}, {"new_name", text("Third")}}), item("tree_remove", {{"name", text("Third")}})});
  auto left = copy.program->program_trees();
  REQUIRE(left);
  CHECK(std::ranges::none_of(*left, [](const program::ProgramTree& tr) { return tr.name == "Third" || tr.name == "Second"; }));
}

TEST_CASE("a tree's modification number counts each change Ghidra's TreeManager counts") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto modification = [&] {
    auto all = copy.program->program_trees();
    REQUIRE(all);
    REQUIRE_FALSE(all->empty());
    return all->front().modification;
  };
  // A new block in a fragment of its own: fragmentAdded, then addMemoryBlock.
  std::int64_t before = modification();
  REQUIRE(applier.apply(item("block_create", {{"name", text("counted")}, {"address", text("ram:70000000")}, {"length", Value::integer(16)}, {"fill", Value::integer(0)}})));
  CHECK(modification() == before + 2);
  // Removed, its emptied fragment leaves its one parent (groupRemoved), then removeMemoryBlock's.
  before = modification();
  REQUIRE(applier.apply(item("block_remove", {{"name", text("counted")}})));
  CHECK(modification() == before + 2);
  // The image base: imageBaseChanged(commit).
  before = modification();
  const program::Address base = copy.program->image_base();
  char moved[48];
  std::snprintf(moved, sizeof moved, "%s:%llx", base.space->name.c_str(), static_cast<unsigned long long>(base.offset + 0x100000));
  auto rebased = applier.apply(item("image_base", {{"address", text(moved)}}));
  REQUIRE_MESSAGE(rebased, (rebased ? "" : rebased.error().to_string()));
  CHECK(modification() == before + 1);
  // The program renamed through its root: setProgramName's update, then nameChanged's.
  before = modification();
  REQUIRE(applier.apply(item("group_rename", {{"name", text(copy.program->name())}, {"new_name", text("counted program")}})));
  CHECK(modification() == before + 2);
}

TEST_CASE("search and replace: rows checked before anything changes, applied as one step") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // An enum whose values have comments, two namespaces and two labels to rename.
  REQUIRE(applier.apply(item("type_define", {{"kind", text("enum")}, {"path", text("/e/color")}, {"length", Value::integer(4)},
                                             {"values", Value::list({Value::object({{"name", text("RED_X")}, {"value", Value::integer(1)}, {"comment", text("warm")}}),
                                                                     Value::object({{"name", text("BLUE_X")}, {"value", Value::integer(2)}})})}})));
  const std::string at = copy.entry();
  REQUIRE_FALSE(at.empty());
  REQUIRE(applier.apply(item("create_label", {{"address", text(at)}, {"name", text("old_one")}})));
  REQUIRE(applier.apply(item("create_namespace", {{"name", text("ns_old")}})));
  REQUIRE(applier.apply(item("create_namespace", {{"name", text("ns_new")}})));

  ReplaceQuery q;
  q.find = "  _X ";  // trimmed, as Ghidra trims it
  q.replace = "_Y";
  q.kinds = {ReplaceKind::EnumValues};
  auto found = find_replacements(*copy.model, q, 100);
  REQUIRE_MESSAGE(found, (found ? "" : found.error().message));
  REQUIRE(found->rows.size() == 2);
  CHECK(found->rows[0].original == "RED_X");  // by value
  CHECK(found->rows[0].preview == "RED_Y");
  CHECK(found->rows[0].type == "Enum Value");
  CHECK(found->rows[0].status == ReplaceRow::Status::Ok);
  auto applied = apply(target, replacement_changeset(found->rows, "Replace"), {});
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().message));
  // The value's comment kept, which Ghidra's quick fix drops.
  const program::DataTypeRecord* color = nullptr;
  for (const program::DataTypeRecord& t : copy.editor->types().all()) {
    if (copy.editor->types().path(t.id) == "/e/color") color = &t;
  }
  REQUIRE(color != nullptr);
  bool red = false;
  for (std::size_t i = 0; i < color->values.size(); ++i) {
    if (color->values[i].first == "RED_Y") red = i < color->value_comments.size() && color->value_comments[i] == "warm";
  }
  CHECK(red);

  // A namespace renamed to one that's there is an error before anything's applied; labels may
  // share a name, so that's only a warning. Two rows giving one name to namespaces clash too.
  q.find = "old";
  q.replace = "new";
  q.kinds = {ReplaceKind::Namespaces, ReplaceKind::Labels};
  found = find_replacements(*copy.model, q, 100);
  REQUIRE(found);
  const auto row = [&](std::string_view original) -> const ReplaceRow* {
    for (const ReplaceRow& r : found->rows) {
      if (r.original == original) return &r;
    }
    return nullptr;
  };
  REQUIRE(row("ns_old") != nullptr);
  CHECK(row("ns_old")->status == ReplaceRow::Status::Error);
  CHECK(row("ns_old")->message == "A Namespace symbol with name ns_new already exists in namespace Global");
  CHECK(row("ns_old")->items.empty());
  REQUIRE(row("old_one") != nullptr);
  CHECK(row("old_one")->status == ReplaceRow::Status::Ok);
  const ChangeSet cs = replacement_changeset(found->rows, "Replace \"old\" with \"new\"");
  CHECK(cs.items.size() == 1);
  REQUIRE(apply(target, cs, {}));
  CHECK(copy.has_label(at, "new_one"));

  // A regular expression's groups; a literal replacement's $ stays a $.
  q.regex = true;
  q.find = "new_(.*)";
  q.replace = "$1_again";
  q.kinds = {ReplaceKind::Labels};
  found = find_replacements(*copy.model, q, 100);
  REQUIRE(found);
  REQUIRE(row("new_one") != nullptr);
  CHECK(row("new_one")->preview == "one_again");
  q.regex = false;
  q.find = "new_";
  q.replace = "$1";
  found = find_replacements(*copy.model, q, 100);
  REQUIRE(found);
  CHECK(row("new_one")->preview == "$1one");
  // A blank new name isn't one; the limit says there were more.
  q.replace = "";
  q.find = "new_one";
  found = find_replacements(*copy.model, q, 100);
  REQUIRE(found);
  CHECK(row("new_one")->status == ReplaceRow::Status::Error);
  q.find = "_";
  q.kinds = {ReplaceKind::Labels, ReplaceKind::Functions};
  found = find_replacements(*copy.model, q, 1);
  REQUIRE(found);
  CHECK(found->rows.size() == 1);
  CHECK(found->more);
  q.kinds.clear();
  CHECK_FALSE(find_replacements(*copy.model, q, 10));
}

TEST_CASE("string candidates in a charset are found and made strings with its setting") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // Undefined bytes somewhere initialized: Shift_JIS "日本語テキスト" and a NUL.
  std::optional<program::Address> at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!at && b.initialized() && b.start.space->is_loaded() && b.length >= 64 && !copy.model->defined_unit(b.start)) at = b.start;
  }
  if (!at) return;
  const std::vector<std::uint8_t> sjis = {0x93, 0xfa, 0x96, 0x7b, 0x8c, 0xea, 0x83, 0x65, 0x83, 0x4c, 0x83, 0x58, 0x83, 0x67, 0x00};
  std::vector<std::uint8_t> padded = sjis;
  padded.resize(64, 0);  // NULs after it, so it's the one string there
  REQUIRE(applier.apply(item("clear", {{"address", text(at->str())}, {"end", text(program::Address{at->space, at->offset + 63}.str())}})));
  REQUIRE(applier.apply(item("write_bytes", {{"address", text(at->str())}, {"hex", Value::bytes(padded)}})));
  search::StringQuery q;
  q.ascii = false;
  q.charsets = {"Shift_JIS"};
  search::Scope scope;
  scope.within.emplace();
  scope.within->add(*at, program::Address{at->space, at->offset + 63});
  auto s = search::find_strings(*copy.model, q, scope, 100);
  REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
  (*s)->run();
  const auto& found = (*s)->results().matches;
  REQUIRE(found.size() == 1);
  CHECK(found[0].address == *at);
  CHECK(found[0].text == "日本語テキスト");
  CHECK(found[0].length == sjis.size());
  CHECK(found[0].field == "Shift_JIS");
  // Make String: a string with the charset as its setting, as Encoded Strings makes it.
  const ChangeSet made = make_strings(found, "Make Strings");
  REQUIRE(made.items.size() == 2);
  CHECK(made.items[1].op == "data_setting");
  REQUIRE(apply(target, made, {}));
  REQUIRE(copy.model->data_type_at(*at));
  CHECK(*copy.model->data_type_at(*at) == "string");
  CHECK(copy.model->defined_data_containing(*at)->length == static_cast<int>(sjis.size()));
}

TEST_CASE("Pascal strings are found and made as MakeStringsTask makes them, with Make String's options") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  std::optional<program::Address> at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!at && b.initialized() && b.start.space->is_loaded() && b.length >= 64 && !copy.model->defined_unit(b.start)) at = b.start;
  }
  if (!at) return;
  const auto plus = [&](std::uint64_t n) { return program::Address{at->space, at->offset + n}; };
  // A PascalString, its NUL and a pad byte to 4; then bytes no string starts in, and a
  // PascalString255 its 2-byte length doesn't count.
  const std::vector<std::uint8_t> bytes = {0x05, 0x00, 'H', 'e', 'l', 'l', 'o', 0x00, 0x00, 0xfe, 0xfe, 0x07, 'G', 'o', 'o', 'd', 'b', 'y', 'e', 0xff};
  REQUIRE(applier.apply(item("clear", {{"address", text(at->str())}, {"end", text(plus(63).str())}})));
  REQUIRE(applier.apply(item("write_bytes", {{"address", text(at->str())}, {"hex", Value::bytes(bytes)}})));
  search::StringQuery q;
  q.pascal = true;
  q.min_length = 5;
  search::Scope scope;
  scope.within.emplace();
  scope.within->add(*at, plus(bytes.size() - 1));
  auto s = search::find_strings(*copy.model, q, scope, 100);
  REQUIRE_MESSAGE(s, (s ? "" : s.error().message));
  (*s)->run();
  const auto& found = (*s)->results().matches;
  REQUIRE(found.size() == 2);
  // PascalUtil: the 2-byte length before "Hello", its NUL left out; the 1-byte one before
  // "Goodbye".
  CHECK(found[0].address == *at);
  CHECK(found[0].field == "PascalString");
  CHECK(found[0].length == 7);
  CHECK(found[0].text == "Hello");
  CHECK(found[1].address == plus(11));
  CHECK(found[1].field == "PascalString255");
  CHECK(found[1].length == 8);
  CHECK(found[1].text == "Goodbye");
  // Make String with Include Alignment Nulls to 4 and Auto Label: the pad byte is Alignment data
  // of its own, and the label the type's default prefix.
  changeset::MakeStringOptions make;
  make.alignment = 4;
  make.alignment_nulls = true;
  make.auto_label = true;
  REQUIRE(apply(target, make_strings({found[0]}, "Make Strings", make), {}));
  REQUIRE(copy.model->data_type_at(*at));
  CHECK(*copy.model->data_type_at(*at) == "PascalString");
  CHECK(copy.model->defined_data_containing(*at)->length == 7);
  REQUIRE(copy.model->data_type_at(plus(7)));
  CHECK(*copy.model->data_type_at(plus(7)) == "Alignment");
  const program::Symbol* label = copy.model->primary_symbol(*at);
  REQUIRE(label != nullptr);
  CHECK(copy.model->symbols().name(*label) == "p_Hello");
  // Make Char Array from the second character on: what's left is a plain string's, as chars.
  changeset::MakeStringOptions array;
  array.char_array = true;
  array.offset = 2;
  REQUIRE(apply(target, make_strings({found[1]}, "Make Char Arrays", array), {}));
  CHECK_FALSE(copy.model->data_type_at(plus(11)));
  REQUIRE(copy.model->data_type_at(plus(14)));
  CHECK(*copy.model->data_type_at(plus(14)) == "char[5]");
  // In the way, and not to be cut short: left out, the item doing nothing.
  changeset::MakeStringOptions plain;
  REQUIRE(apply(target, make_strings({found[1]}, "Make Strings", plain), {}));
  CHECK(*copy.model->data_type_at(plus(14)) == "char[5]");
  CHECK_FALSE(copy.model->data_type_at(plus(11)));
  // Truncate If Needed: a Pascal string's own length wins over the one cut short (Dynamic's
  // getLength), so what's in the way is cleared instead.
  plain.truncate = true;
  REQUIRE(apply(target, make_strings({found[1]}, "Make Strings", plain), {}));
  REQUIRE(copy.model->data_type_at(plus(11)));
  CHECK(*copy.model->data_type_at(plus(11)) == "PascalString255");
  CHECK(copy.model->defined_data_containing(plus(11))->length == 8);
}

TEST_CASE("Make String makes the built-in string, never a program's type of its name (edit-check seed 63)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  std::optional<program::Address> at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!at && b.initialized() && b.start.space->is_loaded() && b.length >= 64 && !copy.model->defined_unit(b.start)) at = b.start;
  }
  if (!at) return;
  // Two types named "string" that aren't alike: a typedef of the name (as DWARF's std::string),
  // and the built-in resolved into the program by a setting on it.
  REQUIRE(applier.apply(item("type_define", {{"kind", text("typedef")}, {"path", text("/T/string")}, {"type", text("dword")}})));
  REQUIRE(applier.apply(item("type_setting", {{"type", text("/string")}, {"name", text("renderUnicode")}})));
  std::vector<std::uint8_t> bytes = {'H', 'e', 'l', 'l', 'o', 0};
  bytes.resize(64, 0);
  REQUIRE(applier.apply(item("clear", {{"address", text(at->str())}, {"end", text(program::Address{at->space, at->offset + 63}.str())}})));
  REQUIRE(applier.apply(item("write_bytes", {{"address", text(at->str())}, {"hex", Value::bytes(bytes)}})));
  auto made = applier.apply(item("make_string", {{"address", text(at->str())}, {"length", Value::integer(6)}, {"type", text("string")}}));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().message));
  REQUIRE(copy.model->data_type_at(*at));
  CHECK(*copy.model->data_type_at(*at) == "string");
  // And a char array of it.
  REQUIRE(applier.apply(item("clear", {{"address", text(at->str())}, {"end", text(program::Address{at->space, at->offset + 63}.str())}})));
  auto array = applier.apply(item("make_string", {{"address", text(at->str())}, {"length", Value::integer(6)}, {"type", text("string")}, {"char_array", Value::boolean(true)}}));
  REQUIRE_MESSAGE(array, (array ? "" : array.error().message));
  CHECK(*copy.model->data_type_at(*at) == "char[6]");
}

TEST_CASE("Create Structure keeps the references from what it covers, and makes those of its pointers past it (edit-check seed 63)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.history = true;
  Applier applier(target, options);
  const program::AddressSpace* ram = copy.program->addresses().default_space();
  const program::Address handle{ram, 0x104008};  // __dso_handle, which points at itself
  const auto refs = [&] {
    std::vector<std::pair<std::uint64_t, int>> out;
    if (const auto it = copy.model->references().from().find(handle); it != copy.model->references().from().end()) {
      for (const program::Reference& r : it->second) out.emplace_back(r.to.offset, r.op);
    }
    return out;
  };
  REQUIRE(refs() == std::vector<std::pair<std::uint64_t, int>>{{0x104008, 0}});
  auto made = applier.apply(item("structure_create", {{"address", text(program::Address{ram, 0x103ff8}.str())}, {"length", Value::integer(33)}}));
  REQUIRE_MESSAGE(made, (made ? "" : made.error().message));
  CHECK(refs() == std::vector<std::pair<std::uint64_t, int>>{{0x104008, 0}});
  // Another made over the start of it (edit-check seed 63's 1846): the first is cleared whole and
  // is a member of the new one, past the length given; createData's reference to its pointer
  // stays, as only the length given has its references taken away and put back.
  auto over = applier.apply(item("structure_create", {{"address", text(program::Address{ram, 0x103fe8}.str())}, {"length", Value::integer(24)}}));
  REQUIRE_MESSAGE(over, (over ? "" : over.error().message));
  CHECK(refs() == std::vector<std::pair<std::uint64_t, int>>{{0x104008, 0}});
  // The structure made and applied in two steps, joined: one undo takes both back.
  REQUIRE(copy.model->types().listed_named("/struct_1") != nullptr);
  auto undone = applier.apply(item("undo", {}));
  REQUIRE_MESSAGE(undone, (undone ? "" : undone.error().message));
  CHECK(copy.model->types().listed_named("/struct_1") == nullptr);
  const auto back = copy.model->defined_unit(program::Address{ram, 0x103ff8});
  REQUIRE(back);
  CHECK(back->first == program::Address{ram, 0x103ff8});
}

TEST_CASE("Create Structure after data cut short refuses where it grows back once what's cleared is gone (edit-check seed 64)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const program::AddressSpace* ram = copy.program->addresses().default_space();
  // Two 8-byte instances side by side, then their type grown to 12: the first is cut short by the
  // second (DataDB.computeLength).
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/T/Eight")}, {"members", Value::list({member("dword", "a"), member("dword", "b")})}})));
  const program::Address first{ram, 0x103e00}, second{ram, 0x103e08};
  REQUIRE(applier.apply(item("clear", {{"address", text(first.str())}, {"end", text(program::Address{ram, 0x103e2f}.str())}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(first.str())}, {"type", text("/T/Eight")}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(second.str())}, {"type", text("/T/Eight")}})));
  REQUIRE(applier.apply(item("type_member_add", {{"type", text("/T/Eight")}, {"member", text("dword")}, {"name", text("c")}})));
  const auto unit = copy.model->defined_unit(first);
  REQUIRE(unit);
  CHECK(unit->last == program::Address{ram, 0x103e07});
  // Over the second: once it's cleared the first is 12 bytes again, into the new structure.
  auto made = applier.apply(item("structure_create", {{"address", text(second.str())}, {"length", Value::integer(8)}}));
  REQUIRE_FALSE(made);
  CHECK(made.error().message.find("Conflicting data exists at address 00103e00 to 00103e0b") != std::string::npos);
  // Nothing changed: the second is still there, and no structure was made.
  const auto kept = copy.model->defined_unit(second);
  REQUIRE(kept);
  CHECK(kept->first == second);
  CHECK(copy.model->types().listed_named("/struct") == nullptr);
}

TEST_CASE("Expand Block Up and Down add a block like it and join them, the name kept; Rename Overlay Space renames its addresses") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.history = true;
  Applier applier(target, options);
  const program::AddressSpace* ram = copy.program->addresses().default_space();
  // .rodata (0x102000, initialized) up into the gap before it: zeros, still .rodata.
  const std::uint8_t flags = copy.program->block_at(program::Address{ram, 0x102000})->flags;
  auto up = applier.apply(item("block_expand", {{"address", text(program::Address{ram, 0x102000}.str())}, {"start", text(program::Address{ram, 0x101f00}.str())}}));
  REQUIRE_MESSAGE(up, (up ? "" : up.error().message));
  const program::MemoryBlock* rodata = copy.program->block_at(program::Address{ram, 0x101f00});
  REQUIRE(rodata != nullptr);
  CHECK(rodata->name == ".rodata");
  CHECK(rodata->start.offset == 0x101f00);
  CHECK(rodata->length == 0x140);
  CHECK(rodata->initialized());
  CHECK(rodata->flags == flags);
  CHECK(copy.program->block_at(program::Address{ram, 0x102000}) == rodata);
  // .bss (uninitialized) down: still uninitialized, still .bss.
  auto down = applier.apply(item("block_expand", {{"address", text(program::Address{ram, 0x104018}.str())}, {"end", text(program::Address{ram, 0x1040ff}.str())}}));
  REQUIRE_MESSAGE(down, (down ? "" : down.error().message));
  const program::MemoryBlock* bss = copy.program->block_at(program::Address{ram, 0x1040ff});
  REQUIRE(bss != nullptr);
  CHECK(bss->name == ".bss");
  CHECK(bss->start.offset == 0x104018);
  CHECK_FALSE(bss->initialized());
  // Into another block, or the wrong way: refused.
  CHECK_FALSE(applier.apply(item("block_expand", {{"address", text(program::Address{ram, 0x104000}.str())}, {"start", text(program::Address{ram, 0x103ff0}.str())}})));
  auto wrong = applier.apply(item("block_expand", {{"address", text(program::Address{ram, 0x104000}.str())}, {"end", text(program::Address{ram, 0x104000}.str())}}));
  REQUIRE_FALSE(wrong);
  CHECK(wrong.error().message.find("End must be greater than") != std::string::npos);
  // Undone: .bss as it was.
  REQUIRE(applier.apply(item("undo", {})));
  CHECK(copy.program->block_at(program::Address{ram, 0x1040ff}) == nullptr);

  // An overlay, a label in it, then the space renamed.
  REQUIRE(applier.apply(item("block_create", {{"name", text("ov")}, {"address", text(program::Address{ram, 0x200000}.str())}, {"length", Value::integer(0x100)}, {"fill", Value::integer(0)}, {"overlay", Value::boolean(true)}})));
  const program::AddressSpace* ov = copy.program->addresses().find("ov");
  REQUIRE(ov != nullptr);
  REQUIRE(applier.apply(item("create_label", {{"address", text("ov:200010")}, {"name", text("in_overlay")}})));
  auto renamed = applier.apply(item("overlay_rename", {{"name", text("ov")}, {"new_name", text("ov2")}}));
  REQUIRE_MESSAGE(renamed, (renamed ? "" : renamed.error().message));
  CHECK(copy.program->addresses().find("ov") == nullptr);
  REQUIRE(copy.program->addresses().find("ov2") != nullptr);
  const auto label = copy.model->find("in_overlay");
  REQUIRE(label);
  CHECK(label->space->name == "ov2");
  CHECK(label->offset == 0x200010);
  CHECK_FALSE(applier.apply(item("overlay_rename", {{"name", text("ov2")}, {"new_name", text("ram")}})));
  CHECK_FALSE(applier.apply(item("overlay_rename", {{"name", text("ov2")}, {"new_name", text("a:b")}})));
  CHECK_FALSE(applier.apply(item("overlay_rename", {{"name", text("ram")}, {"new_name", text("ram2")}})));
  REQUIRE(applier.apply(item("undo", {})));
  CHECK(copy.program->addresses().find("ov") != nullptr);
}

TEST_CASE("Force Union Field's facet: a local named for the field and address in the hash's storage, renamed when forced again, and facets no longer of a union dropped (writeUnionFacet)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto main = copy.model->find("main");
  REQUIRE(main);
  const program::Function* f = copy.model->function_at(*main);
  REQUIRE(f != nullptr);
  REQUIRE(applier.apply(item("type_define", {{"kind", text("union")}, {"path", text("/u")},
                                             {"members", Value::list({Value::object({{"type", text("int")}, {"name", text("i")}}),
                                                                      Value::object({{"type", text("float")}, {"name", text("f")}})})}})));
  const program::Address at{main->space, main->offset + 4};
  const auto facets = [&] {
    std::vector<program::Variable> out;
    for (const program::Variable& v : copy.model->functions().local_variables(*copy.model->function_at(*main))) {
      if (v.name.starts_with("unionfacet")) out.push_back(v);
    }
    return out;
  };
  const auto facet = [&](std::string type, int field, std::int64_t hash, bool by_address) {
    return applier.apply(item("union_facet", {{"entry", text(main->str())}, {"type", text(std::move(type))}, {"field", Value::integer(field)},
                                              {"address", text(at.str())}, {"hash", Value::integer(hash)}, {"address_based", Value::boolean(by_address)}}));
  };
  // By address: named for it, in the hash's storage, first used 4 bytes in, of the union a pointer points to.
  auto made = facet("/u *", 1, 0x4012345678, true);
  REQUIRE_MESSAGE(made, (made ? "" : made.error().message));
  auto now = facets();
  REQUIRE(now.size() == 1);
  CHECK(now[0].name == std::format("unionfaceta2_{:x}", at.offset));
  CHECK(now[0].first_use == 4);
  REQUIRE(now[0].storage.varnodes.size() == 1);
  CHECK(now[0].storage.varnodes[0].address.space == copy.program->addresses().hash_space());
  CHECK(now[0].storage.varnodes[0].address.offset == 0x4012345678);
  CHECK(now[0].storage.varnodes[0].size == 4);
  // Forced again there as another field: the one facet, renamed.
  REQUIRE(facet("/u", 0, 0x4099999999, true));
  now = facets();
  REQUIRE(now.size() == 1);
  CHECK(now[0].name == std::format("unionfaceta1_{:x}", at.offset));
  CHECK(now[0].storage.varnodes[0].address.offset == 0x4012345678);
  // By hash, another hash there: a second facet, its name made its own by the hash.
  REQUIRE(facet("/u *", 0, 0x4000000abc, false));
  REQUIRE(facet("/u *", 0, 0x4000000def, false));
  now = facets();
  REQUIRE(now.size() == 3);
  CHECK(std::ranges::count_if(now, [&](const program::Variable& v) { return v.name == std::format("unionfacet1_{:x}", at.offset); }) == 1);
  CHECK(std::ranges::count_if(now, [&](const program::Variable& v) { return v.name == std::format("unionfacet1_{:x}_def", at.offset); }) == 1);
  // A facet whose type is no longer a union goes the next time one is written.
  REQUIRE(applier.apply(item("variable_retype", {{"entry", text(main->str())}, {"name", text(std::format("unionfacet1_{:x}_def", at.offset))}, {"type", text("double")}})));
  // The hash's facet found again, but as the union, not a pointer to it: its hash storage can't be
  // resized, so nothing changes (Ghidra renames it first and keeps that).
  auto resized = facet("/u", 1, 0x4000000abc, false);
  REQUIRE_FALSE(resized);
  CHECK(resized.error().message.find("Storage can't be resized") != std::string::npos);
  CHECK(facets().size() == 3);
  // As the same pointer: renamed for its new field, and the one no longer a union gone.
  auto again = facet("/u *", 1, 0x4000000abc, false);
  REQUIRE_MESSAGE(again, (again ? "" : again.error().message));
  now = facets();
  CHECK(now.size() == 2);
  CHECK(std::ranges::none_of(now, [&](const program::Variable& v) { return v.name.ends_with("_def"); }));
  CHECK(std::ranges::count_if(now, [&](const program::Variable& v) { return v.name == std::format("unionfacet2_{:x}", at.offset) && v.storage.varnodes[0].address.offset == 0x4000000abc; }) == 1);

  // Two facets at one address, the older with the larger hash: by address, the one FunctionDB lists
  // first (by storage) is kept and renamed, the other goes (edit-check seed 69).
  const program::Address at2{main->space, main->offset + 8};
  const auto facet_at = [&](std::string type, int field, std::int64_t hash, bool by_address) {
    return applier.apply(item("union_facet", {{"entry", text(main->str())}, {"type", text(std::move(type))}, {"field", Value::integer(field)},
                                              {"address", text(at2.str())}, {"hash", Value::integer(hash)}, {"address_based", Value::boolean(by_address)}}));
  };
  REQUIRE(facet_at("/u *", 0, 0x4000000fff, false));
  REQUIRE(facet_at("/u", 0, 0x4000000111, false));
  auto by_address = facet_at("/u", 0, 0x4000000222, true);
  REQUIRE_MESSAGE(by_address, (by_address ? "" : by_address.error().message));
  int here = 0;
  for (const program::Variable& v : facets()) {
    if (v.first_use != 8) continue;
    ++here;
    CHECK(v.name == std::format("unionfaceta1_{:x}", at2.offset));
    CHECK(v.storage.varnodes[0].address.offset == 0x4000000111);
  }
  CHECK(here == 1);
}

TEST_CASE("Processor Options: the program's default disassembly context is what a flow starts from, over the specs' defaults") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto main = copy.model->find("main");
  REQUIRE(main);
  const program::Function* f = copy.model->function_at(*main);
  REQUIRE(f != nullptr);
  const program::Address first = f->body.front().first, last = f->body.front().second;
  // Fields it hasn't, or values that don't read, are passed over.
  const program::RegisterModel& registers = copy.program->registers();
  CHECK_FALSE(program::processor_options_context(registers, {"noSuchField=1", "longMode=x", "RAX=1"}));
  const auto options_value = program::processor_options_context(registers, {"longMode=0"});
  REQUIRE(options_value);
  CHECK(options_value->as(*registers.find("longMode")).has_value());
  CHECK(options_value->as(*registers.find("longMode")).unsigned_value() == 0);
  // main's code cleared and disassembled again: its second instruction's text.
  REQUIRE(applier.apply(item("function_remove", {{"entry", text(first.str())}})));
  const auto redo = [&] {
    REQUIRE(applier.apply(item("clear", {{"address", text(first.str())}, {"end", text(last.str())}})));
    auto done = applier.apply(item("disassemble", {{"address", text(first.str())}}));
    REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
    return copy.model->code_unit_text(program::Address{first.space, copy.model->unit_end(first).offset + 1});
  };
  // In long mode, as the specs have it: SUB RSP.
  const std::string long_mode = redo();
  CHECK_MESSAGE(long_mode.find("RSP") != std::string::npos, long_mode);
  // Processor Options with longMode 0: the same bytes as 32-bit code.
  copy.program->set_disassembly_context(options_value);
  const std::string legacy = redo();
  CHECK_MESSAGE(legacy.starts_with("DEC"), legacy);
  // Taken away: what was disassembled keeps the context it was given, stored where it differs
  // from the specs' (as Ghidra's flow does); cleared with its registers, it's long mode again.
  copy.program->set_disassembly_context(std::nullopt);
  CHECK(redo().starts_with("DEC"));
  REQUIRE(applier.apply(item("clear_options", {{"address", text(first.str())}, {"end", text(last.str())}, {"options", Value::object({{"instructions", Value::boolean(true)}, {"registers", Value::boolean(true)}})}})));
  const std::string again = redo();
  CHECK_MESSAGE(again.find("RSP") != std::string::npos, again);
}

TEST_CASE("a stored bit-field is as long as its bits need, whatever its id's spare storage flag says (Merge Data Types, edit-check seed 68)") {
  // BitFieldDBDataType.getBitFieldDataType leaves the id's extra-storage bit unused: _IO_FILE's
  // _flags2 (int:24) is 3 bytes, so its merge into an unpacked structure leaves 119 for the next.
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-0c95ea1a", "/programs-x86_64-linux-gnu-0c95ea1a/O2g/cpp_exceptions")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const program::DataTypeManager& types = copy.model->types();
  REQUIRE(types.listed_named("/DWARF/struct_FILE.h/_IO_FILE") != nullptr);
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/m/into")}, {"length", Value::integer(8)}})));
  auto merged = applier.apply(item("type_merge", {{"type", text("/m/into")}, {"from", text("/DWARF/struct_FILE.h/_IO_FILE")}}));
  REQUIRE_MESSAGE(merged, (merged ? "" : merged.error().message));
  const program::DataTypeRecord* into = types.listed_named("/m/into");
  REQUIRE(into != nullptr);
  CHECK(into->length == 216);
  std::map<int, std::pair<int, std::string>> at;
  for (const program::TypeComponent& c : into->components) at[static_cast<int>(c.offset)] = {static_cast<int>(c.length), c.name.value_or("")};
  CHECK(at[116] == std::pair<int, std::string>{3, "_flags2"});
  CHECK(at[119] == std::pair<int, std::string>{1, "_short_backupbuf"});
}

TEST_CASE("a stored bit-field wider than its base is the bytes of its base's bits (BitFieldDBDataType's id read back)") {
  // char:10 keeps its declared 10 bits in its id, but its effective size is char's 8: one byte.
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const program::DataTypeManager& types = copy.model->types();
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/m/wide")}, {"length", Value::integer(2)}})));
  auto inserted = applier.apply(item("type_bitfield_insert", {{"type", text("/m/wide")}, {"offset", Value::integer(0)}, {"byte_width", Value::integer(1)},
                                                              {"bit_offset", Value::integer(0)}, {"base", text("char")}, {"bits", Value::integer(10)}, {"name", text("w")}}));
  REQUIRE_MESSAGE(inserted, (inserted ? "" : inserted.error().message));
  REQUIRE(applier.apply(item("type_define", {{"kind", text("struct")}, {"path", text("/m/narrow")}, {"length", Value::integer(1)}})));
  auto merged = applier.apply(item("type_merge", {{"type", text("/m/narrow")}, {"from", text("/m/wide")}}));
  REQUIRE_MESSAGE(merged, (merged ? "" : merged.error().message));
  const program::DataTypeRecord* narrow = types.listed_named("/m/narrow");
  REQUIRE(narrow != nullptr);
  REQUIRE_FALSE(narrow->components.empty());
  CHECK(narrow->components.front().offset == 0);
  CHECK(narrow->components.front().length == 1);
  CHECK(narrow->components.front().name == std::optional<std::string>("w"));
}

TEST_CASE("a bit-field's value is its bits of the bytes they lie in, written as its base writes them (BitFieldDataType.getRepresentation)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto ok = [&](const Item& i) {
    auto r = applier.apply(i);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  };
  // Bytes to read them from: 0x8d 0x01 0x07 0x00, in data of their own.
  std::string at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (b.name == ".data" && b.initialized() && b.length >= 8) at = b.start.str();
  }
  REQUIRE_FALSE(at.empty());
  const program::Address top = *parse_address(*copy.program, at);
  ok(item("type_define", {{"kind", text("enum")}, {"path", text("/bits/e")}, {"length", Value::integer(4)},
                          {"values", Value::list({Value::object({{"name", text("ONE")}, {"value", Value::integer(1)}}), Value::object({{"name", text("TWO")}, {"value", Value::integer(2)}})})}}));
  ok(item("type_define", {{"kind", text("struct")}, {"path", text("/bits/s")}, {"length", Value::integer(4)}}));
  const auto field = [&](const char* base, int offset, int bit, int bits, const char* name) {
    ok(item("type_bitfield_insert", {{"type", text("/bits/s")}, {"offset", Value::integer(offset)}, {"byte_width", Value::integer(1)}, {"bit_offset", Value::integer(bit)},
                                     {"base", text(base)}, {"bits", Value::integer(bits)}, {"name", text(name)}}));
  };
  field("uint", 0, 0, 1, "one");
  field("uint", 0, 1, 3, "six");
  field("int", 0, 4, 4, "eight");
  field("bool", 1, 0, 1, "yes");
  field("/bits/e", 2, 0, 2, "both");
  ok(item("clear", {{"address", text(at)}, {"end", text(program::Address{top.space, top.offset + 7}.str())}}));
  ok(item("write_bytes", {{"address", text(at)}, {"hex", Value::bytes({0x8d, 0x01, 0x07, 0x00})}}));
  ok(item("create_data", {{"address", text(at)}, {"type", text("/bits/s")}}));
  const program::DataTypeManager& types = copy.model->types();
  const program::DataTypeRecord* s = types.listed_named("/bits/s");
  REQUIRE(s != nullptr);
  std::map<std::string, std::string> shown;
  for (std::size_t i = 0; i < s->components.size(); ++i) {
    if (!types.bitfield(s->components[i].type)) continue;
    CHECK(types.length(s->components[i].type) == 1);  // the byte its bits are in, whatever its base
    const auto unit = copy.model->data_unit(top, {static_cast<int>(i)});
    REQUIRE(unit);
    auto v = program::value_representation(*copy.program, types, copy.model->data_settings(), nullptr, listing::ListingModel::defined_data_of(*unit));
    shown[s->components[i].name.value_or("")] = v ? *v : "<" + v.error().message + ">";
  }
  CHECK(shown == std::map<std::string, std::string>{{"one", "1h"}, {"six", "6h"}, {"eight", "8h"}, {"yes", "TRUE"}, {"both", "ONE | TWO"}});
}

TEST_CASE("a merged structure keeps its pointers' targets, a pointer to nothing too (Merge Data Types, edit-check seeds 67 and 68)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const program::DataTypeManager& types = copy.model->types();
  const auto define = [&](const std::string& json) {
    auto cs = changeset::from_json(json);
    REQUIRE(cs);
    for (const changeset::Item& i : cs->items) {
      auto r = applier.apply(i);
      REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
    }
  };
  define(R"({"op": "type_define", "kind": "struct", "path": "/m/into", "members": [{"type": "pointer32", "name": "p"}, {"type": "undefined4"}]})");
  define(R"({"op": "type_define", "kind": "struct", "path": "/m/from", "members": [{"type": "undefined4"}, {"type": "undefined4"}, {"type": "char *", "name": "c"}]})");
  auto merged = applier.apply(item("type_merge", {{"type", text("/m/into")}, {"from", text("/m/from")}}));
  REQUIRE_MESSAGE(merged, (merged ? "" : merged.error().message));
  const program::DataTypeRecord* into = types.listed_named("/m/into");
  REQUIRE(into != nullptr);
  std::map<std::string, std::string> type_of;
  for (const program::TypeComponent& c : into->components) type_of[c.name.value_or("")] = types.path(c.type);
  CHECK(type_of["p"] == "/pointer32");
  CHECK(type_of["c"] == "/char *");
}

TEST_CASE("Merge Data Types: enums, unions and structures by Ghidra's merger rules, the merged-from replaced everywhere; conflicts refused") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto define = [&](const std::string& json) {
    auto cs = changeset::from_json(json);
    REQUIRE(cs);
    for (const changeset::Item& i : cs->items) {
      auto r = applier.apply(i);
      REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
    }
  };
  const program::DataTypeManager& types = copy.model->types();
  const auto merge = [&](std::string to, std::string from) { return applier.apply(item("type_merge", {{"type", text(std::move(to))}, {"from", text(std::move(from))}})); };
  // Enums: the values of both; a name with two values refuses.
  define(R"({"op": "type_define", "kind": "enum", "path": "/m/e1", "length": 1, "values": [{"name": "A", "value": 1}, {"name": "B", "value": 2}]})");
  define(R"({"op": "type_define", "kind": "enum", "path": "/m/e2", "length": 4, "values": [{"name": "B", "value": 2, "comment": "bee"}, {"name": "C", "value": 3}]})");
  define(R"({"op": "type_define", "kind": "enum", "path": "/m/e3", "length": 1, "values": [{"name": "A", "value": 5}]})");
  auto enums = merge("/m/e1", "/m/e2");
  REQUIRE_MESSAGE(enums, (enums ? "" : enums.error().message));
  const program::DataTypeRecord* e1 = types.listed_named("/m/e1");
  REQUIRE(e1 != nullptr);
  CHECK(e1->length == 4);
  CHECK(e1->values.size() == 3);
  CHECK(types.listed_named("/m/e2") == nullptr);  // replaced by e1
  auto clash = merge("/m/e1", "/m/e3");
  REQUIRE_FALSE(clash);
  CHECK(clash.error().message.ends_with("Enums have different values for name \"A\". 1 and 5"));
  CHECK_FALSE(merge("/m/e1", "/m/e1"));
  // Unions: a field of the other's name and type is one; another is added.
  define(R"({"op": "type_define", "kind": "union", "path": "/m/u1", "members": [{"type": "int", "name": "i"}, {"type": "float", "name": "f"}]})");
  define(R"({"op": "type_define", "kind": "union", "path": "/m/u2", "members": [{"type": "int", "name": "i"}, {"type": "char[4]", "name": "c"}]})");
  REQUIRE(types.listed_named("/m/u1") != nullptr);
  CHECK(types.listed_named("/m/u1")->components.size() == 2);
  auto unions = merge("/m/u1", "/m/u2");
  REQUIRE_MESSAGE(unions, (unions ? "" : unions.error().message));
  const program::DataTypeRecord* u1 = types.listed_named("/m/u1");
  REQUIRE(u1 != nullptr);
  CHECK(u1->components.size() == 3);
  // Structures: the other's members placed in undefined bytes, the structure grown; a member's
  // other type where one is refuses. Data of the merged-from is of the merged-into after.
  define(R"({"op": "type_define", "kind": "struct", "path": "/m/s1", "members": [{"type": "int", "name": "a"}, {"type": "undefined4"}]})");
  define(R"({"op": "type_define", "kind": "struct", "path": "/m/s2", "members": [{"type": "undefined4"}, {"type": "int", "name": "b"}, {"type": "short", "name": "c"}]})");
  define(R"({"op": "type_define", "kind": "struct", "path": "/m/s3", "members": [{"type": "float", "name": "a"}]})");
  const auto rodata = copy.model->find("_IO_stdin_used");
  REQUIRE(rodata);
  REQUIRE(applier.apply(item("clear", {{"address", text(rodata->str())}, {"end", text(program::Address{rodata->space, rodata->offset + 9}.str())}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(rodata->str())}, {"type", text("/m/s2")}})));
  auto structures = merge("/m/s1", "/m/s2");
  REQUIRE_MESSAGE(structures, (structures ? "" : structures.error().message));
  const program::DataTypeRecord* s1 = types.listed_named("/m/s1");
  REQUIRE(s1 != nullptr);
  CHECK(s1->length == 10);
  std::vector<std::string> names;
  for (const program::TypeComponent& c : s1->components) names.push_back(c.name.value_or(""));
  CHECK(names == std::vector<std::string>{"a", "b", "c"});
  CHECK(types.listed_named("/m/s2") == nullptr);
  const auto unit = copy.model->defined_unit(*rodata);
  REQUIRE(unit);
  CHECK(copy.model->code_unit_text(*rodata).find("s1") != std::string::npos);
  auto conflict = merge("/m/s1", "/m/s3");
  REQUIRE_FALSE(conflict);
  CHECK(conflict.error().message.ends_with("Conflict at offset 0. Incompatible datatype already defined here."));
  // Of different kinds: refused as Ghidra words it.
  auto kinds = merge("/m/s1", "/m/u1");
  REQUIRE_FALSE(kinds);
  CHECK(kinds.error().message.ends_with("Can't merge non-structure 'u1' datatype into structure 's1' "));
}

TEST_CASE("Clear Flow and Repair stores the context a repaired fall-through starts with, as repairFallThroughContextFrom does (edit-check seed 69)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  listing::ListingModel& m = *copy.model;
  const auto main = m.find("main");
  const auto entry = m.find("_start");
  REQUIRE(main);
  REQUIRE(entry);
  const std::optional<program::Address> start = program::Address{entry->space, m.unit_end(*entry).offset + 1};  // past its entry
  // main's first instruction falls into data that only _start's code refers to.
  const program::Address into{main->space, m.unit_end(*main).offset + 1};
  REQUIRE(applier.apply(item("function_remove", {{"entry", text(main->str())}})));
  REQUIRE(applier.apply(item("clear", {{"address", text(into.str())}, {"end", text(m.unit_end(into).str())}})));
  // Bytes that aren't an instruction in long mode (PUSH ES): disassembled again, nothing's laid
  // down, so the context stays (as one laid down with the defaults would take it away).
  auto written = applier.apply(item("write_bytes", {{"address", text(into.str())}, {"hex", Value::bytes({0x06, 0x06, 0x06, 0x06})}}));
  REQUIRE_MESSAGE(written, (written ? "" : written.error().message));
  REQUIRE(applier.apply(item("create_data", {{"address", text(into.str())}, {"type", text("undefined4")}})));
  REQUIRE(applier.apply(item("ref_memory", {{"from", text(start->str())}, {"to", text(into.str())}, {"op_index", Value::integer(-1)}, {"type", text("READ")}})));
  const program::Register* context = copy.program->registers().find("contextreg");
  REQUIRE(context != nullptr);
  CHECK_FALSE(m.register_context().stored(*context, into));
  // _start's flow cleared, the data with it: main's first instruction falls into what was cleared,
  // so the context it gives its fall-through is stored there.
  auto done = applier.apply(item("clear_flow", {{"address", text(start->str())}, {"data", Value::boolean(true)}, {"labels", Value::boolean(false)}, {"repair", Value::boolean(true)}}));
  REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
  const auto stored = m.register_context().stored(*context, into);
  REQUIRE(stored);
  const program::RegisterValue long_mode = stored->as(*copy.program->registers().find("longMode"));
  CHECK(long_mode.has_value());
  CHECK(long_mode.unsigned_value() == 1);
  CHECK_FALSE(m.is_instruction(into));
}

TEST_CASE("a member whose type is replaced loses its settings, as setComponentDataType removes them (edit-check seed 69)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const auto ok = [&](changeset::Item i) {
    auto r = applier.apply(i);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  };
  ok(item("type_define", {{"kind", text("enum")}, {"path", text("/r/e1")}, {"length", Value::integer(4)}, {"values", Value::list({Value::object({{"name", text("A")}, {"value", Value::integer(1)}})})}}));
  ok(item("type_define", {{"kind", text("enum")}, {"path", text("/r/e2")}, {"length", Value::integer(4)}, {"values", Value::list({Value::object({{"name", text("B")}, {"value", Value::integer(2)}})})}}));
  ok(item("type_define", {{"kind", text("struct")}, {"path", text("/r/s")}, {"members", Value::list({Value::object({{"type", text("/r/e1")}, {"name", text("x")}}), Value::object({{"type", text("dword")}, {"name", text("y")}})})}}));
  ok(item("type_setting", {{"type", text("/r/s")}, {"ordinal", Value::integer(0)}, {"name", text("endian")}, {"value", Value::integer(1)}}));
  ok(item("type_setting", {{"type", text("/r/s")}, {"ordinal", Value::integer(1)}, {"name", text("endian")}, {"value", Value::integer(1)}}));
  const program::DataTypeManager& types = copy.model->types();
  const auto member_setting = [&](int ordinal) -> std::optional<std::int64_t> {
    const program::DataTypeRecord* s = types.listed_named("/r/s");
    REQUIRE(s != nullptr);
    const program::TypeComponent& c = s->components[static_cast<std::size_t>(ordinal)];
    const program::DataSettings::Value* v = copy.model->data_settings().find(types, copy.program->image_base(), c.type, "endian", c.key);
    return v != nullptr ? v->number : std::nullopt;
  };
  REQUIRE(member_setting(0) == std::optional<std::int64_t>(1));
  // e1 replaced by e2: x is an e2 now, without its setting; y keeps its own.
  ok(item("type_replace", {{"type", text("/r/e1")}, {"with", text("/r/e2")}}));
  CHECK(types.name(types.listed_named("/r/s")->components[0].type) == "e2");
  CHECK_FALSE(member_setting(0));
  CHECK(member_setting(1) == std::optional<std::int64_t>(1));
}

TEST_CASE("clearing data takes its instance settings with it (dataManager.deleteAddressRange)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  std::optional<program::Address> at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!at && b.initialized() && b.start.space->is_loaded() && b.length >= 16 && !copy.model->defined_unit(b.start)) at = b.start;
  }
  if (!at) return;
  const std::string end = program::Address{at->space, at->offset + 15}.str();
  REQUIRE(applier.apply(item("clear", {{"address", text(at->str())}, {"end", text(end)}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(at->str())}, {"type", text("string")}, {"length", Value::integer(8)}})));
  REQUIRE(applier.apply(item("data_setting", {{"address", text(at->str())}, {"name", text("translated")}, {"value", Value::integer(1)}})));
  REQUIRE(copy.model->data_settings().instance_names(*at) == std::vector<std::string>{"translated"});
  // Cleared, the setting goes; data made there again starts without it.
  REQUIRE(applier.apply(item("clear", {{"address", text(at->str())}, {"end", text(program::Address{at->space, at->offset + 7}.str())}})));
  CHECK(copy.model->data_settings().instance_names(*at).empty());
  REQUIRE(applier.apply(item("create_data", {{"address", text(at->str())}, {"type", text("string")}, {"length", Value::integer(8)}})));
  CHECK(copy.model->data_settings().instance_names(*at).empty());
  // And so when data of another type takes its place, clearing what's in the way.
  REQUIRE(applier.apply(item("data_setting", {{"address", text(at->str())}, {"name", text("translated")}, {"value", Value::integer(1)}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(at->str())}, {"type", text("unicode")}, {"length", Value::integer(8)}, {"clear", text("all")}})));
  CHECK(*copy.model->data_type_at(*at) == "unicode");
  CHECK(copy.model->data_settings().instance_names(*at).empty());
}

TEST_CASE("labels and comments copied as Copy Special copies them paste at their offsets in any program (CodeUnitInfoPasteCmd)") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // Two undefined places 0x40 bytes long, in one initialized block.
  std::optional<program::Address> from;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!from && b.initialized() && b.start.space->is_loaded() && b.length >= 0x100) from = b.start;
  }
  if (!from) return;
  const auto plus = [](program::Address a, std::uint64_t n) { return program::Address{a.space, a.offset + n}; };
  const program::Address to = plus(*from, 0x80);
  REQUIRE(applier.apply(item("clear", {{"address", text(from->str())}, {"end", text(plus(*from, 0xff).str())}})));
  REQUIRE(applier.apply(item("create_label", {{"address", text(plus(*from, 4).str())}, {"name", text("copied_here")}})));
  REQUIRE(applier.apply(item("comment", {{"address", text(plus(*from, 4).str())}, {"kind", text("EOL")}, {"text", text("first\nsecond")}})));
  REQUIRE(applier.apply(item("comment", {{"address", text(plus(to, 4).str())}, {"kind", text("EOL")}, {"text", text("second\nthird")}})));
  program::AddressSet set;
  set.add(*from, plus(*from, 0x3f));
  const std::vector<copy::MarkupInfo> infos = copy::markup_infos(*copy.model, set, true, true);
  REQUIRE(infos.size() == 1);
  CHECK(infos[0].index == 4);
  REQUIRE(infos[0].primary);
  CHECK(infos[0].primary->name == "copied_here");
  CHECK(infos[0].comments[0] == std::vector<std::string>{"first", "second"});
  const std::string json = copy::markup_json(infos, true, true);
  auto back = copy::parse_markup(json);
  REQUIRE(back);
  REQUIRE(back->infos.size() == 1);
  CHECK(back->infos[0].primary->name == "copied_here");
  // Pasted at `to`: the label made, the comment's lines kept with the new ones it lacked after.
  auto pasted = applier.apply(item("markup_paste", {{"address", text(to.str())}, {"infos", text(json)}}));
  REQUIRE_MESSAGE(pasted, (pasted ? "" : pasted.error().message));
  const program::Symbol* label = copy.model->primary_symbol(plus(to, 4));
  REQUIRE(label != nullptr);
  CHECK(copy.model->symbols().name(*label) == "copied_here");
  CHECK(copy.model->comment_at(plus(to, 4), 0) == "second\nthird\nfirst");
  // Every kind is set, one with nothing as "" (StringUtils.join of none), and "" has no lines to
  // keep (StringUtilities.toLines), so a later paste doesn't start with an empty one.
  CHECK(copy.model->comment_at(plus(to, 4), 1) == std::optional<std::string>(""));
  REQUIRE(applier.apply(item("comment", {{"address", text(plus(*from, 4).str())}, {"kind", text("PRE")}, {"text", text("top")}})));
  REQUIRE(applier.apply(item("markup_paste", {{"address", text(to.str())}, {"from", text(from->str())}, {"end", text(plus(*from, 0x3f).str())}})));
  CHECK(copy.model->comment_at(plus(to, 4), 1) == std::optional<std::string>("top"));
  CHECK(copy.model->comment_at(plus(to, 4), 0) == "second\nthird\nfirst");
  // Pasting where no code unit starts says so, and leaves the rest made.
  REQUIRE(applier.apply(item("create_data", {{"address", text(plus(to, 0x40).str())}, {"type", text("dword")}})));
  auto offcut = applier.apply(item("markup_paste", {{"address", text(plus(to, 0x3e).str())}, {"infos", text(json)}, {"comments", Value::boolean(false)}}));
  REQUIRE(offcut);
  CHECK_FALSE(*offcut->find("pasted")->as_bool());
  // The Local GhidraURL, as DomainFile.getLocalProjectURL makes it.
  copy::What what;
  what.cursor = *from;
  what.project_dir = "/home/someone/my projects";
  what.project_name = "demo";
  what.program_path = "/folder/hello";
  auto url = copy::copy_as(*copy.model, "ghidra_url", what);
  REQUIRE(url);
  CHECK(*url == "ghidra:/home/someone/my%20projects/demo?/folder/hello#" + program::ghidra_address_string(*from));
  // A structure's first member comment is its data's EOL comment, until the structure grows past
  // what the data has room for: then it has no components (getNumComponents -1), so none.
  auto grown = applier.apply(item("type_define", {{"kind", text("struct")},
                                                  {"path", text("/T/Grown")},
                                                  {"members", Value::list({member("dword", "first", {{"comment", text("first field")}}), member("dword", "second")})}}));
  REQUIRE_MESSAGE(grown, (grown ? "" : grown.error().to_string()));
  const program::Address placed = plus(*from, 0x10);
  REQUIRE(applier.apply(item("create_data", {{"address", text(placed.str())}, {"type", text("/T/Grown")}})));
  REQUIRE(applier.apply(item("create_data", {{"address", text(plus(placed, 8).str())}, {"type", text("dword")}})));
  // Copied are the code units with a comments record (getCodeUnitIterator(COMMENT_PROPERTY)).
  REQUIRE(applier.apply(item("comment", {{"address", text(placed.str())}, {"kind", text("PRE")}, {"text", text("above")}})));
  CHECK(copy.model->component_comment_at(placed) == std::optional<std::string>("first field"));
  program::AddressSet grown_set;
  grown_set.add(placed, plus(placed, 7));
  auto before = copy::markup_infos(*copy.model, grown_set, false, true);
  REQUIRE(before.size() == 1);
  CHECK(before[0].comments[0] == std::vector<std::string>{"first field"});
  CHECK(before[0].comments[1] == std::vector<std::string>{"above"});
  auto longer = applier.apply(item("type_length", {{"type", text("/T/Grown")}, {"length", Value::integer(12)}}));
  REQUIRE_MESSAGE(longer, (longer ? "" : longer.error().to_string()));
  const program::DefinedData* short_data = copy.model->defined_data_containing(placed);
  REQUIRE(short_data != nullptr);
  REQUIRE(short_data->length == 8);
  CHECK(copy.model->component_comment_at(placed) == std::optional<std::string>());
  auto after = copy::markup_infos(*copy.model, grown_set, false, true);
  REQUIRE(after.size() == 1);
  CHECK(after[0].comments[0].empty());
  CHECK(after[0].comments[1] == std::vector<std::string>{"above"});
}

TEST_CASE("a patch is one step: the code under it read again with its own bytes, and recorded") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  listing::ListingModel& model = *copy.model;
  edit::Editor& e = *copy.editor;
  const auto at_offset = [](program::Address a, std::uint64_t n) { return program::Address{a.space, a.offset + n}; };
  // An instruction of 3 bytes or more with at least 32 bytes of code after it.
  std::optional<listing::ListingModel::DefinedUnit> target;
  for (const program::Function& f : model.functions().all()) {
    if (target || f.external || !model.is_instruction(f.entry)) continue;
    program::Address a = f.entry;
    for (int i = 0; i < 64 && !target; ++i) {
      const auto u = model.defined_unit(a);
      if (!u || !u->instruction) break;
      if (u->last.offset - u->first.offset >= 2) {
        program::Address b = at_offset(u->last, 1);
        std::uint64_t run = 0;
        while (run < 32) {
          const auto next = model.defined_unit(b);
          if (!next || !next->instruction) break;
          run += next->last.offset - next->first.offset + 1;
          b = at_offset(next->last, 1);
        }
        if (run >= 32) target = u;
      }
      a = at_offset(u->last, 1);
    }
  }
  REQUIRE(target);
  const program::Address first = target->first;
  const auto length = static_cast<std::size_t>(target->last.offset - first.offset + 1);
  std::vector<std::byte> original(length);
  REQUIRE(copy.program->read(first, original));
  const std::string after_text = model.code_unit_text(at_offset(target->last, 1));
  const std::size_t steps = e.undo_names().size();
  const auto patch = [&](program::Address at, std::vector<std::byte> bytes, edit::PatchOptions options = {}) {
    edit::PatchResult result;
    REQUIRE(e.step(edit::patch_step_name(model, at, bytes), [&]() -> Result<void> {
      auto done = e.patch(at, bytes, model, options);
      if (!done) return std::unexpected(done.error());
      result = std::move(*done);
      return {};
    }));
    model.apply(e.changes());
    return result;
  };
  const auto record = [&](program::Address at) { return model.provenance_records().find(at, program::kAboutPatch); };

  // NOPs over the whole instruction: one step, a NOP at each byte, the code after it as it was.
  edit::PatchOptions noted;
  noted.note = "skip the check";
  const edit::PatchResult nops = patch(first, std::vector<std::byte>(length, std::byte{0x90}), noted);
  CHECK(nops.changed);
  CHECK(e.undo_names().size() == steps + 1);
  for (std::size_t i = 0; i < length; ++i) {
    const auto u = model.defined_unit(at_offset(first, i));
    REQUIRE(u);
    CHECK(u->instruction);
    CHECK(u->first == at_offset(first, i));
    CHECK(model.code_unit_text(u->first) == "NOP");
  }
  CHECK(model.code_unit_text(at_offset(target->last, 1)) == after_text);
  // Its record: where, how long, what was there, who and why.
  const program::ProvenanceRecord* r = record(first);
  REQUIRE(r != nullptr);
  CHECK(r->length == static_cast<std::int64_t>(length));
  CHECK(r->previous == program::hex_bytes(original));
  CHECK(r->source == "user");
  CHECK(r->note == "skip the check");
  std::string nop_hex;
  for (std::size_t i = 0; i < length; ++i) nop_hex += "90";
  CHECK(r->hash == program::content_hash(nop_hex));
  CHECK_FALSE(r->time.empty());
  CHECK(listing::provenance_content(model, first, program::kAboutPatch) == program::hex_bytes(std::vector<std::byte>(length, std::byte{0x90})));

  // A patch over part of it joins its record, which still knows the bytes before both.
  patch(at_offset(first, 1), {std::byte{0xcc}});
  r = record(first);
  REQUIRE(r != nullptr);
  CHECK(r->length == static_cast<std::int64_t>(length));
  CHECK(r->previous == program::hex_bytes(original));
  CHECK(r->note == "skip the check");
  CHECK(model.code_unit_text(at_offset(first, 1)) == "INT3");
  CHECK(record(at_offset(first, 1)) == nullptr);

  // Writing back what was there: the instruction again, and no record.
  const edit::PatchResult back = patch(first, original);
  CHECK(back.changed);
  CHECK(record(first) == nullptr);
  REQUIRE(model.defined_unit(first));
  CHECK(model.defined_unit(first)->last == target->last);
  // The same bytes again change nothing.
  CHECK_FALSE(patch(first, original).changed);

  // NOPs that end on the first byte of an instruction: the rest of it is read again as code, on
  // until the code meets an instruction boundary.
  std::set<program::Address> starts;
  std::optional<program::Address> inside;
  for (program::Address a = first; a.offset < first.offset + 64;) {
    const auto u = model.defined_unit(a);
    if (!u || !u->instruction) break;
    starts.insert(u->first);
    if (!inside && u->first.offset > first.offset + 1 && u->last.offset - u->first.offset >= 2) inside = u->first;
    a = at_offset(u->last, 1);
  }
  REQUIRE(inside);
  const auto sled = static_cast<std::size_t>(inside->offset - first.offset + 1);
  const edit::PatchResult tail = patch(first, std::vector<std::byte>(sled, std::byte{0x90}));
  CHECK(model.code_unit_text(*inside) == "NOP");
  CHECK(tail.disassembled.contains(at_offset(*inside, 1)));
  program::Address walk = at_offset(*inside, 1);
  bool met = false;
  for (int i = 0; i < 16 && !met; ++i) {
    const auto u = model.defined_unit(walk);
    REQUIRE_MESSAGE(u, "no code at " << walk.str() << " after the patch");
    CHECK(u->instruction);
    CHECK(u->first == walk);
    walk = at_offset(u->last, 1);
    met = starts.contains(walk);
  }
  CHECK(met);
  // And back: the instructions as they were.
  // What the original listing had there: the record knows.
  const program::ProvenanceRecord* sled_record = record(first);
  REQUIRE(sled_record != nullptr);
  REQUIRE(sled_record->length == static_cast<std::int64_t>(sled));
  patch(first, *program::bytes_of_hex(sled_record->previous));
  CHECK(record(first) == nullptr);
  for (const program::Address& st : starts) {
    CHECK_MESSAGE(model.is_instruction(st), "no instruction again at " << st.str());
    if (const auto u = model.defined_unit(st)) CHECK(u->first == st);
  }

  // A longer instruction runs on into the code after it, which is read again until it meets an
  // instruction boundary: MOV RAX, imm64 is 10 bytes.
  std::vector<std::byte> mov = {std::byte{0x48}, std::byte{0xb8}};
  for (int i = 0; i < 8; ++i) mov.push_back(std::byte{0x11});
  const edit::PatchResult healed = patch(first, mov);
  // It ends where an instruction did, which stays.
  CHECK(starts.contains(at_offset(first, 10)));
  CHECK(model.is_instruction(at_offset(first, 10)));
  CHECK_FALSE(healed.cleared.empty());

  // Ghidra's assembler's way: what's in the bytes' range is cleared and read within it alone.
  std::vector<std::byte> now(10);
  REQUIRE(copy.program->read(first, now));
  edit::PatchOptions assembler;
  assembler.code = edit::PatchOptions::Code::Assembler;
  patch(first, {std::byte{0xc3}}, assembler);
  CHECK(model.code_unit_text(first) == "RET");
  CHECK_FALSE(model.defined_unit(at_offset(first, 1)));
  // Refused over code, as Memory.setBytes refuses.
  edit::PatchOptions refuse;
  refuse.code = edit::PatchOptions::Code::Refuse;
  CHECK_FALSE(e.step("Patch", [&]() -> Result<void> { return e.patch(first, std::vector<std::byte>{std::byte{0x90}}, model, refuse).transform([](const edit::PatchResult&) {}); }));
  // Each patch undoes as one step.
  REQUIRE(e.undo());
  model.apply(e.changes());
  CHECK(model.code_unit_text(first).starts_with("MOV RAX,"));
  CHECK(model.defined_unit(first)->last == at_offset(first, 9));
  REQUIRE(e.undo());
  model.apply(e.changes());
  CHECK(model.defined_unit(first)->last == target->last);
}

TEST_CASE("bytes written in a step are read by its disassembly, and code it cleared is gone to it") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  listing::ListingModel& model = *copy.model;
  edit::Editor& e = *copy.editor;
  const program::Function* f = nullptr;
  for (const program::Function& g : model.functions().all()) {
    if (f == nullptr && !g.external && model.is_instruction(g.entry)) f = &g;
  }
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  const program::Address end{at.space, at.offset + 3};
  const std::vector<std::byte> nops(4, std::byte{0x90});
  // Clear, write and disassemble in one step, as a patch does.
  REQUIRE(e.step("Patch", [&]() -> Result<void> {
    if (auto r = e.clear_code_units(at, end, false, model); !r) return r;
    if (auto r = e.write_bytes(at, nops, model); !r) return r;
    std::vector<std::byte> now(4);
    if (auto r = e.bytes_now(at, now); !r) return r;
    if (now != nops) return fail(Errc::Internal, "the step doesn't see its own bytes");
    program::AddressSet within;
    within.add(at, end);
    auto made = e.disassemble(at, model, &within, true);
    if (!made) return std::unexpected(made.error());
    return {};
  }));
  model.apply(e.changes());
  for (std::uint64_t i = 0; i < 4; ++i) CHECK(model.code_unit_text(program::Address{at.space, at.offset + i}) == "NOP");
}

TEST_CASE("an assembler patch of the bytes already there still clears and disassembles, as patchProgram does") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  listing::ListingModel& model = *copy.model;
  edit::Editor& e = *copy.editor;
  // An instruction of 2 bytes or more in some function.
  std::optional<listing::ListingModel::DefinedUnit> target;
  for (const program::Function& f : model.functions().all()) {
    if (target || f.external || !model.is_instruction(f.entry)) continue;
    const auto u = model.defined_unit(f.entry);
    if (u && u->instruction && u->last.offset > u->first.offset) target = u;
  }
  REQUIRE(target);
  const std::string text = model.code_unit_text(target->first);
  REQUIRE(e.step("clear", [&]() -> Result<void> { return e.clear_code_units(target->first, target->last, false, model); }));
  model.apply(e.changes());
  REQUIRE_FALSE(model.is_instruction(target->first));
  // Its own first byte, patched as the assembler patches: the instruction is back, whole.
  std::vector<std::byte> first(1);
  REQUIRE(copy.program->read(target->first, first));
  edit::PatchOptions options;
  options.code = edit::PatchOptions::Code::Assembler;
  options.record = false;
  edit::PatchResult result;
  REQUIRE(e.step("patch", [&]() -> Result<void> {
    auto done = e.patch(target->first, first, model, options);
    if (!done) return std::unexpected(done.error());
    result = std::move(*done);
    return {};
  }));
  model.apply(e.changes());
  CHECK_FALSE(result.changed);
  CHECK(model.is_instruction(target->first));
  CHECK(model.code_unit_text(target->first) == text);
}

TEST_CASE("the patches are worked out from the file's bytes, joined to their records, less applied relocations") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  listing::ListingModel& model = *copy.model;
  edit::Editor& e = *copy.editor;
  auto before = listing::find_patches(model);
  REQUIRE(before);
  // A loader's relocations aren't patches.
  auto relocations = copy.program->relocations();
  REQUIRE(relocations);
  std::size_t applied = 0;
  for (const program::Relocation& r : *relocations) {
    if ((r.status != 5 && r.status != 6) || !r.bytes) continue;
    ++applied;
    for (const listing::PatchRow& row : before->rows) {
      CHECK_FALSE((row.address <= r.address && r.address.offset < row.address.offset + row.length));
    }
  }
  MESSAGE(applied << " applied relocations, " << before->rows.size() << " rows before");
  const std::size_t rows_before = before->rows.size();
  const program::Function* f = nullptr;
  for (const program::Function& g : model.functions().all()) {
    if (f == nullptr && !g.external && model.is_instruction(g.entry)) f = &g;
  }
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  std::vector<std::byte> original(4);
  REQUIRE(copy.program->read(at, original));
  // A recorded patch, and a raw write no record explains.
  REQUIRE(e.step("Patch", [&]() -> Result<void> {
    edit::PatchOptions o;
    o.note = "test";
    o.source = "script";
    return e.patch(at, std::vector<std::byte>(4, std::byte{0x90}), model, o).transform([](const edit::PatchResult&) {});
  }));
  model.apply(e.changes());
  std::optional<program::Address> raw;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (!raw && b.initialized() && b.start.space->is_loaded() && b.length >= 16 && (b.flags & program::MemoryBlock::Execute) == 0 && !model.defined_unit(b.start) &&
        b.name != ".bss") {
      raw = b.start;
    }
  }
  REQUIRE(raw);
  std::vector<std::byte> raw_was(2);
  REQUIRE(copy.program->read(*raw, raw_was));
  const std::vector<std::byte> raw_new = {raw_was[0] ^ std::byte{0xff}, raw_was[1] ^ std::byte{0xff}};
  REQUIRE(e.step("Write", [&]() -> Result<void> { return e.write_bytes(*raw, raw_new, model); }));
  model.apply(e.changes());
  auto after = listing::find_patches(model);
  REQUIRE(after);
  CHECK(after->rows.size() == rows_before + 2);
  const auto row_at = [&](program::Address a) -> const listing::PatchRow* {
    for (const listing::PatchRow& row : after->rows) {
      if (row.address == a) return &row;
    }
    return nullptr;
  };
  const listing::PatchRow* patched = row_at(at);
  REQUIRE(patched != nullptr);
  CHECK(patched->length == 4);
  CHECK(patched->original == original);
  CHECK(patched->current == std::vector<std::byte>(4, std::byte{0x90}));
  REQUIRE(patched->record);
  CHECK(patched->record->source == "script");
  CHECK(patched->record->note == "test");
  CHECK_FALSE(patched->changed_since);
  CHECK(patched->file_offset.has_value());
  const listing::PatchRow* unrecorded = row_at(*raw);
  REQUIRE(unrecorded != nullptr);
  CHECK_FALSE(unrecorded->record);
  CHECK(unrecorded->length == 2);
  CHECK(unrecorded->original == raw_was);
  CHECK(unrecorded->current == raw_new);
  // Bytes changed under a record since: it says so.
  REQUIRE(e.step("Write", [&]() -> Result<void> { return e.write_bytes(at, std::vector<std::byte>{std::byte{0xcc}}, model, true); }));
  model.apply(e.changes());
  auto changed = listing::find_patches(model);
  REQUIRE(changed);
  bool seen = false;
  for (const listing::PatchRow& row : changed->rows) {
    if (row.address == at) seen = row.changed_since;
  }
  CHECK(seen);
  // Only the unrecorded ones.
  listing::PatchQuery unrecorded_only;
  unrecorded_only.recorded = false;
  auto only = listing::find_patches(model, unrecorded_only);
  REQUIRE(only);
  for (const listing::PatchRow& row : only->rows) CHECK_FALSE(row.record);
}

TEST_CASE("an offset table is data pointing to base + each value, as OffsetTablePlugin makes it, and Geryon's bases") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  listing::ListingModel& model = *copy.model;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  // Undefined bytes somewhere initialized, a table of four dwords written there.
  std::optional<program::Address> at;
  for (const program::MemoryBlock& b : copy.program->blocks()) {
    if (at || !b.initialized() || !b.start.space->is_loaded() || b.length < 64 || (b.flags & program::MemoryBlock::Execute) != 0) continue;
    for (std::uint64_t o = b.start.offset; o + 16 <= b.end().offset && !at; o += 4) {
      bool free = true;
      for (std::uint64_t k = 0; k < 16 && free; ++k) free = !model.defined_unit(program::Address{b.start.space, o + k});
      if (free) at = program::Address{b.start.space, o};
    }
  }
  REQUIRE(at);
  const auto plus = [&](std::int64_t n) { return program::Address{at->space, static_cast<std::uint64_t>(static_cast<std::int64_t>(at->offset) + n)}; };
  ChangeSet table;
  table.items.push_back(item("write_bytes", {{"address", text(at->str())}, {"hex", Value::bytes({0x10, 0, 0, 0, 0x20, 0, 0, 0, 0xf8, 0xff, 0xff, 0xff, 0, 0, 0, 0})}}));
  REQUIRE(apply(target, table, {}));
  OffsetTableQuery q;
  q.within.add(*at, plus(15));
  q.base = *at;
  auto entries = offset_entries(model, q);
  REQUIRE_MESSAGE(entries, (entries ? "" : entries.error().message));
  REQUIRE(entries->size() == 4);
  CHECK((*entries)[1].value == 0x20);
  CHECK((*entries)[2].value == -8);
  CHECK((*entries)[2].target == plus(-8));
  q.is_signed = false;
  CHECK((*offset_entries(model, q))[2].value == 0xfffffff8);
  q.is_signed = true;
  auto cs = offset_table_changeset(model, q);
  REQUIRE(cs);
  REQUIRE(apply(target, *cs, {}));
  for (int i = 0; i < 4; ++i) {
    const program::Address entry = plus(4 * i);
    CHECK(model.data_type_at(entry) == std::optional<std::string>("dword"));
    const auto& from = model.references().from();
    const auto it = from.find(entry);
    REQUIRE_MESSAGE(it != from.end(), entry.str());
    REQUIRE(it->second.size() == 1);
    const program::Reference& r = it->second.front();
    CHECK(r.to == *(*entries)[static_cast<std::size_t>(i)].target);
    CHECK(r.op == 0);
    CHECK(r.primary);
    CHECK(r.source == model.symbols().user_source);
    CHECK(model.ref_type_name(r.type) == "DATA");
  }
  // Geryon's bases: each entry's own address, scaled.
  OffsetTableQuery own = q;
  own.base_kind = OffsetTableQuery::Base::Entry;
  own.scale = 2;
  auto relative = offset_entries(model, own);
  REQUIRE(relative);
  CHECK((*relative)[1].target == plus(4 + 0x40));
  // Not over instructions; not 3 bytes.
  OffsetTableQuery bad = q;
  bad.size = 3;
  CHECK_FALSE(offset_entries(model, bad));
}

TEST_CASE("Organize writes each way of dividing a program into a new tree that still holds all of memory, names unique, nothing empty") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  for (const OrganizeKind kind : {OrganizeKind::Subroutine, OrganizeKind::Dominance, OrganizeKind::ComplexityDepth, OrganizeKind::Namespace,
                                  OrganizeKind::SourceFile, OrganizeKind::Library, OrganizeKind::Tag}) {
    CAPTURE(organize_kind_name(kind));
    OrganizeOptions options;
    options.kind = kind;
    if (kind == OrganizeKind::Subroutine) options.model = "Isolated Entry";
    auto nodes = organize(*copy.model, options);
    REQUIRE_MESSAGE(nodes, (nodes ? "" : nodes.error().message));
    auto cs = organize_changeset(*copy.model, options, *nodes);
    REQUIRE(cs);
    auto r = apply(target, *cs);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
    auto trees = copy.program->program_trees();
    REQUIRE(trees);
    const auto t = std::ranges::find(*trees, organize_tree_name(kind, options.model), &program::ProgramTree::name);
    REQUIRE(t != trees->end());
    // Every address of memory in one fragment; no fragment empty; no name twice.
    program::AddressSet all;
    std::set<std::string> names;
    std::uint64_t total = 0;
    for (const auto& [id, name] : t->fragments) {
      CHECK(names.insert(name).second);
      program::AddressSet held;
      if (auto it = t->ranges.find(id); it != t->ranges.end()) {
        for (const auto& [first, last] : it->second) held.add(first, last);
      }
      CHECK_MESSAGE(!held.empty(), name);
      total += held.count();
      all.add(held);
    }
    for (const auto& [id, name] : t->modules) CHECK(names.insert(name).second);
    CHECK(all == copy.model->memory());
    CHECK(total == all.count());
    if (kind == OrganizeKind::Dominance || kind == OrganizeKind::ComplexityDepth) CHECK(t->modules.size() > 1);
  }
  // In place, under a folder of the default tree, with Ghidra's counted names.
  OrganizeOptions here;
  here.kind = OrganizeKind::ComplexityDepth;
  here.in_place = true;
  here.tree = "Program Tree";
  here.counts_in_names = true;
  auto nodes = organize(*copy.model, here);
  REQUIRE(nodes);
  auto cs = organize_changeset(*copy.model, here, *nodes);
  REQUIRE(cs);
  REQUIRE(apply(target, *cs));
  auto trees = copy.program->program_trees();
  REQUIRE(trees);
  const auto t = std::ranges::find(*trees, std::string("Program Tree"), &program::ProgramTree::name);
  REQUIRE(t != trees->end());
  CHECK(std::ranges::any_of(t->modules, [](const auto& m) { return m.second.starts_with("Level 0   ["); }));

  // Sort by name and by address; Auto Rename from the lowest address's label.
  {
    auto sorted = sort_changeset(*copy.model, "By Dominance", "/", SortBy::Name);
    REQUIRE(sorted);
    REQUIRE(apply(target, *sorted));
    auto after = copy.program->program_trees();
    REQUIRE(after);
    const auto d = std::ranges::find(*after, std::string("By Dominance"), &program::ProgramTree::name);
    REQUIRE(d != after->end());
    std::vector<std::string> names;
    for (const std::int64_t c : d->children.at(0)) names.push_back(c < 0 ? d->fragments.at(-c) : d->modules.at(c));
    CHECK(std::ranges::is_sorted(names));
    REQUIRE(apply(target, *sort_changeset(*copy.model, "By Dominance", "/", SortBy::Address)));
    // Sorting again changes nothing.
    CHECK(sort_changeset(*copy.model, "By Dominance", "/", SortBy::Address)->items.empty());
  }
  {
    REQUIRE(apply(target, ChangeSet{"", "", {item("fragment_create", {{"name", text("Renamable")}, {"tree", text("By Dominance")}}),
                                             item("fragment_move_into", {{"name", text("Renamable")}, {"address", text(copy.entry())}, {"end", text(copy.entry())}, {"tree", text("By Dominance")}})}}));
    auto renamed = auto_rename_changeset(*copy.model, "By Dominance", {"Renamable"}, false);
    // Dominance named a fragment for the function already: one rename onto it is refused.
    REQUIRE_FALSE(renamed);
    CHECK(renamed.error().message.ends_with("already exists"));
    REQUIRE(apply(target, ChangeSet{"", "", {item("tree_create", {{"name", text("Plain")}})}}));
    REQUIRE(apply(target, ChangeSet{"", "", {item("fragment_create", {{"name", text("Renamable")}, {"tree", text("Plain")}}),
                                             item("fragment_move_into", {{"name", text("Renamable")}, {"address", text(copy.entry())}, {"end", text(copy.entry())}, {"tree", text("Plain")}})}}));
    renamed = auto_rename_changeset(*copy.model, "Plain", {"Renamable"}, false);
    REQUIRE(renamed);
    REQUIRE(renamed->items.size() == 1);
    REQUIRE(apply(target, *renamed));
    const program::Symbol* s = copy.model->primary_symbol(*copy.program->addresses().parse(copy.entry()));
    REQUIRE(s != nullptr);
    auto after = copy.program->program_trees();
    const auto plain = std::ranges::find(*after, std::string("Plain"), &program::ProgramTree::name);
    CHECK(std::ranges::any_of(plain->fragments, [&](const auto& f) { return f.second == copy.model->symbols().name(*s); }));
  }
}

TEST_CASE("function tags are made, commented, renamed (merged onto a taken name) and deleted; property maps removed whole or in a range") {
  Copy copy;
  if (!copy.open()) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  const auto run = [&](std::vector<Item> items) {
    ChangeSet cs;
    cs.items = std::move(items);
    auto r = apply(target, cs);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  };
  const auto refused = [&](Item one) {
    ChangeSet cs;
    cs.items = {std::move(one)};
    return !apply(target, cs);
  };
  const auto tags = [&] {
    std::map<std::string, std::string> out;
    auto all = copy.program->function_tags();
    REQUIRE(all);
    for (const program::FunctionTag& t : *all) out[t.name] = t.comment;
    return out;
  };
  const std::string entry = copy.entry();
  const auto tags_of_entry = [&] {
    for (const program::Function& f : copy.model->functions().all()) {
      if (f.entry.str() == entry) return f.tags;
    }
    return std::vector<std::string>{};
  };
  run({item("tag_create", {{"tag", text("crypto")}, {"comment", text("ciphers")}}), item("tag_create", {{"tag", text("crypto")}, {"comment", text("ignored")}}),
       item("function_tag", {{"entry", text(entry)}, {"tag", text("old")}, {"on", Value::boolean(true)}})});
  CHECK(tags().at("crypto") == "ciphers");
  run({item("tag_comment", {{"tag", text("old")}, {"comment", text("to go")}})});
  CHECK(tags().at("old") == "to go");
  // Onto a name taken: refused, or merged, the function keeping one tag.
  CHECK(refused(item("tag_rename", {{"tag", text("old")}, {"new_name", text("crypto")}})));
  run({item("tag_rename", {{"tag", text("old")}, {"new_name", text("crypto")}, {"merge", Value::boolean(true)}})});
  CHECK_FALSE(tags().contains("old"));
  CHECK(tags_of_entry() == std::vector<std::string>{"crypto"});
  run({item("tag_rename", {{"tag", text("crypto")}, {"new_name", text("ciphers")}})});
  CHECK(tags_of_entry() == std::vector<std::string>{"ciphers"});
  run({item("tag_delete", {{"tag", text("ciphers")}})});
  CHECK(tags_of_entry().empty());
  CHECK_FALSE(tags().contains("ciphers"));
  // A property map: values set, some removed by range, then all of it.
  const program::Address at = *copy.program->addresses().parse(entry);
  const auto plus = [&](std::uint64_t n) { return program::Address{at.space, at.offset + n}.str(); };
  run({item("prop_set", {{"address", text(plus(0))}, {"map", text("mine")}, {"kind", text("int")}, {"value", Value::integer(1)}}),
       item("prop_set", {{"address", text(plus(4))}, {"map", text("mine")}, {"kind", text("int")}, {"value", Value::integer(2)}}),
       item("prop_set", {{"address", text(plus(8))}, {"map", text("mine")}, {"kind", text("int")}, {"value", Value::integer(3)}})});
  run({item("prop_remove_range", {{"map", text("mine")}, {"address", text(plus(2))}, {"end", text(plus(8))}})});
  auto values = copy.program->property_values();
  REQUIRE(values);
  CHECK(std::ranges::count_if(*values, [](const program::PropertyValue& v) { return v.map == "mine"; }) == 1);
  run({item("prop_map_remove", {{"map", text("mine")}})});
  CHECK(copy.editor->writer().find_table("Property Map - mine") == nullptr);
  auto registered = copy.editor->writer().get("Properties", db::Value{.kind = db::FieldKind::String, .bytes = "mine"});
  REQUIRE(registered);
  CHECK_FALSE(registered->has_value());
}

TEST_CASE("string_translate: a translation kept in StringTranslations, shown in » « and named from, shown or not, and cleared as Ghidra's TranslationSettingsDefinition does") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  const auto run = [&](std::vector<Item> items) {
    ChangeSet cs;
    cs.items = std::move(items);
    auto r = apply(target, cs);
    REQUIRE_MESSAGE(r, (r ? "" : r.error().message));
  };
  const auto refused = [&](Item one) {
    ChangeSet cs;
    cs.items = {std::move(one)};
    return !apply(target, cs);
  };
  // A string, and data that isn't one.
  const program::DefinedData* string = nullptr;
  const program::DefinedData* other = nullptr;
  for (const auto& [a, d] : copy.model->defined_data()) {
    const program::StringData sd = program::string_data(*copy.program, copy.model->types(), copy.model->data_settings(), d);
    if (string == nullptr && sd.has_string_value && sd.is_string && sd.value && sd.value->size() > 2) string = &d;
    if (other == nullptr && !sd.has_string_value) other = &d;
  }
  REQUIRE(string != nullptr);
  REQUIRE(other != nullptr);
  // What its bytes are read as; data that isn't a string has none.
  CHECK(program::string_data(*copy.program, copy.model->types(), copy.model->data_settings(), *string).charset == "US-ASCII");
  CHECK(program::string_data(*copy.program, copy.model->types(), copy.model->data_settings(), *other).charset.empty());
  const program::Address at = string->address;
  const std::string not_a_string = other->address.str();
  const std::string where = at.str();
  const auto shown = [&] {
    auto r = program::value_representation(*copy.program, copy.model->types(), copy.model->data_settings(), nullptr, copy.model->defined_data().at(at));
    return r ? *r : std::string();
  };
  const std::string original = shown();
  REQUIRE_FALSE(original.empty());
  const auto setting = [&]() -> std::optional<std::int64_t> {
    const program::DataSettings::Value* v = copy.model->data_settings().find(copy.model->types(), copy.model->defined_data().at(at), "translated");
    return v != nullptr ? v->number : std::nullopt;
  };
  const auto map_value = [&]() -> std::optional<std::string> {
    auto values = copy.program->property_values();
    REQUIRE(values);
    for (const program::PropertyValue& v : *values) {
      if (v.map == "StringTranslations" && v.address == at) return v.text;
    }
    return std::nullopt;
  };
  const auto registered = [&] {
    auto row = copy.editor->writer().get("Properties", db::Value{.kind = db::FieldKind::String, .bytes = "StringTranslations"});
    REQUIRE(row);
    return row->has_value();
  };

  // Clearing where there's no map makes the map first, its Properties row alone.
  REQUIRE_FALSE(registered());
  run({item("string_translate", {{"address", text(where)}})});
  CHECK(registered());
  CHECK(copy.editor->writer().find_table("Property Map - StringTranslations") == nullptr);
  // Translated: kept in the map and shown, as getTranslatedStringRepresentation writes it.
  run({item("string_translate", {{"address", text(where)}, {"translation", text("Bonjour")}})});
  CHECK(map_value() == std::optional<std::string>("Bonjour"));
  CHECK(setting() == std::optional<std::int64_t>(1));
  CHECK(shown() == "\u00bbBonjour\u00ab");
  const program::StringData sd = program::string_data(*copy.program, copy.model->types(), copy.model->data_settings(), copy.model->defined_data().at(at));
  CHECK(sd.show_translated);
  REQUIRE(sd.translated);
  CHECK(*sd.translated == U"Bonjour");
  // Its label is made from what it shows (StringDataInstance.getLabel).
  CHECK(copy.model->dynamic_name(at).starts_with("s_Bonjour_"));
  // Shown or not: the setting's two values, always stored.
  run({item("string_translation_shown", {{"address", text(where)}, {"shown", Value::boolean(false)}})});
  CHECK(setting() == std::optional<std::int64_t>(0));
  CHECK(shown() == original);
  CHECK_FALSE(copy.model->dynamic_name(at).starts_with("s_Bonjour_"));
  run({item("string_translation_shown", {{"address", text(where)}})});
  CHECK(shown() == "\u00bbBonjour\u00ab");
  // Cleared: the value and the setting go, and the string shows again.
  run({item("string_translate", {{"address", text(where)}})});
  CHECK_FALSE(map_value());
  CHECK_FALSE(setting());
  CHECK(shown() == original);
  // Only a string has one.
  CHECK(refused(item("string_translate", {{"address", text(not_a_string)}, {"translation", text("x")}})));
  CHECK(refused(item("string_translation_shown", {{"address", text(not_a_string)}})));
}

TEST_CASE("comments_set inside an instruction comments the instruction, as SetCommentsCmd takes the code unit containing the address") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  // An instruction longer than a byte, commented from its second byte.
  std::optional<program::Address> start;
  for (const auto& [at, stored] : copy.model->instruction_reader().all()) {
    if (copy.model->instruction_reader().length(stored) > 1) {
      start = at;
      break;
    }
  }
  REQUIRE(start);
  const program::Address inside{start->space, start->offset + 1};
  REQUIRE(applier.apply(item("comments_set", {{"address", text(inside.str())}, {"eol", text("on the instruction")}})));
  auto on_start = copy.editor->comment(*start, edit::CommentKind::Eol);
  REQUIRE(on_start);
  CHECK(*on_start == std::optional<std::string>("on the instruction"));
  auto on_inside = copy.editor->comment(inside, edit::CommentKind::Eol);
  REQUIRE(on_inside);
  CHECK_FALSE(on_inside->has_value());
}

TEST_CASE("compiler_spec: another of the language's compiler specs, its options reset, its organization, the processor's markup, and undone") {
  Copy copy;
  if (!copy.open("programs-x86_64-linux-gnu-96217183", "/programs-x86_64-linux-gnu-96217183/O2g/hello")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  target.reopen_model = [&]() -> Result<listing::ListingModel*> {
    auto opened = listing::ListingModel::open(*copy.program, listing::ListingModel::default_config(*copy.program));
    if (!opened) return std::unexpected(opened.error());
    copy.model = std::move(*opened);
    copy.editor->use_model(copy.model.get());
    return copy.model.get();
  };
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.history = true;
  Applier applier(target, options);
  const auto stored = [&](std::string_view table, std::string_view key) -> std::string {
    db::Value k;
    k.kind = db::FieldKind::String;
    k.bytes = std::string(key);
    auto r = copy.editor->writer().get(table, k);
    REQUIRE(r);
    return *r ? (**r).values.at(0).bytes : std::string("<none>");
  };
  REQUIRE(copy.program->compiler_spec_id() == "gcc");
  REQUIRE(stored("DataTypeManager", "dataOrg.long_size") == "8");
  // What resetProgramOptions takes away.
  REQUIRE(applier.apply(item("option_set", {{"list", text("Decompiler")}, {"name", text("Prototype Evaluation")}, {"type", text("string")}, {"value", text("__stdcall")}})));
  REQUIRE(applier.apply(item("option_set", {{"list", text("Specification Extensions")}, {"name", text("prototype_mine")}, {"type", text("string")}, {"value", text("<prototype/>")}})));
  REQUIRE(applier.apply(item("option_set", {{"list", text("Decompiler")}, {"name", text("Kept")}, {"type", text("string")}, {"value", text("yes")}})));

  CHECK_FALSE(applier.apply(item("compiler_spec", {{"compiler", text("no-such-spec")}})));
  auto changed = applier.apply(item("compiler_spec", {{"compiler", text("windows")}}));
  REQUIRE_MESSAGE(changed, (changed ? "" : changed.error().to_string()));
  CHECK(copy.program->compiler_spec_id() == "windows");
  CHECK(stored("Program", "Compiler Spec ID") == "windows");
  CHECK(stored("Program", "Language ID") == "x86:LE:64:default");
  // Windows' LLP64: a long is 4 bytes, the default, which DataOrganizationImpl.save leaves unsaid.
  CHECK(stored("DataTypeManager", "dataOrg.long_size") == "<none>");
  CHECK(stored("DataTypeManager", "dataOrg.pointer_size") == "8");
  CHECK(stored("Property Table", "Decompiler.Prototype Evaluation") == "<none>");
  CHECK(stored("Property Table", "Specification Extensions.prototype_mine") == "<none>");
  CHECK(stored("Property Table", "Decompiler.Kept") == "yes");
  CHECK(copy.program->compiler_spec().data_organization.contains("pointer_size"));
  // The model was opened again under it.
  CHECK(&copy.model->program() == copy.program.get());
  // The same spec again changes nothing; undone, the program has gcc's again.
  REQUIRE(applier.apply(item("compiler_spec", {{"compiler", text("windows")}})));
  REQUIRE(applier.apply(item("undo", {})));
  CHECK(copy.program->compiler_spec_id() == "gcc");
  CHECK(stored("Program", "Compiler Spec ID") == "gcc");
  CHECK(stored("DataTypeManager", "dataOrg.long_size") == "8");
  REQUIRE(applier.apply(item("redo", {})));
  CHECK(copy.program->compiler_spec_id() == "windows");
}

TEST_CASE("compiler_spec on a processor with blocks of its own: they and its labels are checked and kept (applyPSpecFixups)") {
  Copy copy;
  if (!copy.open("binary-avr-elf-ea271c24", "/binary-avr-elf-ea271c24/O2g-exe/globals_data.bin")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  std::vector<std::string> said;
  target.log = [&](std::string m) { said.push_back(std::move(m)); };
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  const std::size_t blocks = copy.program->blocks().size();
  std::size_t labels = 0;
  for (const program::Symbol& s : copy.model->symbols().all()) labels += s.type == copy.model->symbols().label_type ? 1 : 0;
  auto changed = applier.apply(item("compiler_spec", {{"compiler", text("iarV1")}}));
  REQUIRE_MESSAGE(changed, (changed ? "" : changed.error().to_string()));
  CHECK(copy.program->compiler_spec_id() == "iarV1");
  // The import made the processor's blocks and labels: the fixups find them as they should be.
  CHECK(copy.program->blocks().size() == blocks);
  std::size_t after = 0;
  for (const program::Symbol& s : copy.model->symbols().all()) after += s.type == copy.model->symbols().label_type ? 1 : 0;
  CHECK(after == labels);
  for (const std::string& m : said) CHECK_MESSAGE(m.find("Failed") == std::string::npos, m);
}

TEST_CASE("a local the decompiler commits in a memory-mapped register (AVR) gets the register's write reference, as createLocalVariable gives it") {
  // edit-check found it (AVR, seed 5, after a switch of compiler spec to iarV1): VariableStorage
  // takes any address but the stack's that the language has a register at for a register, so
  // R21R20 at mem:14 is one, and HighFunctionDBUtil.createLocalVariable adds the WRITE reference
  // to it from the first use. The edits that led there are replayed; the last renames that
  // variable.
  Copy copy;
  if (!copy.open("binary-avr-elf-ea271c24", "/binary-avr-elf-ea271c24/O2g-exe/globals_data.bin")) return;
  const auto& install = test::real_ghidra();
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install, tool).path.value_or(std::filesystem::path());
  }
  REQUIRE_FALSE(binary.empty());
  std::ifstream in(std::filesystem::path(GERYON_TESTS_DIR) / "data/edit/avr-register-reference.jsonl", std::ios::binary);
  REQUIRE(in);
  const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  auto changes = changeset::from_json(text);
  REQUIRE_MESSAGE(changes, (changes ? "" : changes.error().to_string()));
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  target.reopen_model = [&]() -> Result<listing::ListingModel*> {
    auto opened = listing::ListingModel::open(*copy.program, listing::ListingModel::default_config(*copy.program));
    if (!opened) return std::unexpected(opened.error());
    copy.model = std::move(*opened);
    copy.editor->use_model(copy.model.get());
    return copy.model.get();
  };
  target.decompile = [&](program::Address entry) -> Result<decomp::DecodedFunction> {
    decomp::DecompilerPool::Options pool_options;
    pool_options.binary = binary;
    pool_options.processes = 1;
    auto pool = decomp::DecompilerPool::open(*copy.model, pool_options);
    if (!pool) return std::unexpected(pool.error());
    const program::Function* f = copy.model->function_at(entry);
    if (f == nullptr) return fail(Errc::NotFound, "no function at " + entry.str());
    std::optional<Result<decomp::Decompiled>> done;
    (*pool)->submit(*f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> r) { done = std::move(r); });
    (*pool)->wait();
    if (!done || !*done) return fail(Errc::Internal, "the decompile failed");
    if ((*done)->status != decomp::Decompiled::Status::Ok) return fail(Errc::Internal, (*done)->error);
    return decomp::decode_function(decomp::Ids(copy.program->profile()), copy.program->addresses(), (*done)->output);
  };
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  options.keep_going = true;
  options.history = true;
  options.spacing = std::chrono::milliseconds(2);
  auto applied = changeset::apply(target, *changes, options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().to_string()));
  const auto from = parse_address(*copy.program, "code:111c");
  const auto reg = parse_address(*copy.program, "mem:14");
  REQUIRE(from);
  REQUIRE(reg);
  const auto refs = copy.model->references_from(*from);
  CHECK(std::ranges::any_of(refs, [&](const listing::ListingModel::Xref& x) { return x.to == *reg && x.type == "WRITE" && x.op == -1; }));
}

TEST_CASE("mid-flow, a stored context change gives only the bits no flowing field claims back, as getNonFlowValue clears Ghidra's flowing mask") {
  // ARM's condit (noflow) holds cond_full and itmode, which flow and sort after it among contextreg's
  // children, so AbstractProgramContext.initContextBitMasks puts their bits back in the flowing
  // mask: an IT block's stored context, reached from an instruction that isn't its IT, gives only
  // cond_mask. Set Language's re-disassembly met this where a patch had taken an IT instruction out.
  Copy copy;
  if (!copy.open("programs-arm-linux-gnueabihf-2a2c70aa", "/programs-arm-linux-gnueabihf-2a2c70aa/O2s/function_pointers")) return;
  listing::ListingModel& model = *copy.model;
  edit::Editor& e = *copy.editor;
  const auto at = [&](std::uint64_t offset) { return program::Address{copy.program->addresses().default_space(), offset}; };
  REQUIRE(model.code_unit_text(at(0x10660)) == "cmp r2,r3");
  REQUIRE(model.code_unit_text(at(0x10662)) == "ite ge");
  REQUIRE(model.code_unit_text(at(0x10664)) == "mov.ge r0,#0x0");
  REQUIRE(model.code_unit_text(at(0x10666)) == "mov.lt r0,#0x1");
  // The IT becomes asrs r0,r3,#0x4; what it set for the two after it stays stored.
  const std::vector<std::byte> asrs = {std::byte{0x18}, std::byte{0x11}};
  REQUIRE(e.step("Patch", [&]() -> Result<void> {
    if (auto r = e.clear_code_units(at(0x10660), at(0x10667), false, model); !r) return r;
    if (auto r = e.write_bytes(at(0x10662), asrs, model); !r) return r;
    program::AddressSet within;
    within.add(at(0x10660), at(0x10667));
    auto made = e.disassemble(at(0x10660), model, &within, true);
    if (!made) return std::unexpected(made.error());
    return {};
  }));
  model.apply(e.changes());
  CHECK(model.code_unit_text(at(0x10662)) == "asrs r0,r3,#0x4");
  // cond_mask (c) from what's stored, cond_full (eq) from the flow; the first then sets the second's.
  CHECK(model.code_unit_text(at(0x10664)) == "mov.eq r0,#0x0");
  CHECK(model.code_unit_text(at(0x10666)) == "mov.ne r0,#0x1");
  // It was parsed without cond_full, so saveInstructionContext's value goes over what's stored
  // there (RegisterValueStore.setValue) and the IT's ge stays.
  const program::Register* cond_full = copy.program->registers().find("cond_full");
  REQUIRE(cond_full != nullptr);
  const auto stored = model.register_context().stored(*cond_full, at(0x10664));
  REQUIRE(stored);
  CHECK(stored->unsigned_value() == 0xa);
}

TEST_CASE("a parse error keeps the context it was parsed with, the default too, as markInstructionError's setRegisterValue does") {
  // saveInstructionContext clears what's stored where an instruction's context is the default;
  // markInstructionError writes a PARSE error's context wherever it differs from what's there,
  // whatever it is (a sweep over unaligned PowerPC code met this).
  Copy copy;
  if (!copy.open("programs-powerpc-elf-0f12796c", "/programs-powerpc-elf-0f12796c/O2g/tail_calls.o")) return;
  listing::ListingModel& model = *copy.model;
  edit::Editor& e = *copy.editor;
  const program::Function* f = nullptr;
  for (const program::Function& g : model.functions().all()) {
    if (f == nullptr && !g.external && model.is_instruction(g.entry)) f = &g;
  }
  REQUIRE(f != nullptr);
  const program::Address at = f->entry;
  const auto plus = [&](std::uint64_t n) { return program::Address{at.space, at.offset + n}; };
  const program::Register* contextreg = model.instruction_reader().context_register();
  REQUIRE(contextreg != nullptr);
  // ori r0,r0,0, which sets nothing for what follows, then opcode 0: no PowerPC instruction.
  const std::vector<std::byte> bytes = {std::byte{0x60}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}, std::byte{0}};
  auto cleared = e.step("Clear", [&]() -> Result<void> { return e.clear_code_units(at, plus(15), true, model); });
  REQUIRE_MESSAGE(cleared, (cleared ? "" : cleared.error().message));
  model.apply(e.changes());
  auto patched = e.step("Patch", [&]() -> Result<void> {
    if (auto r = e.write_bytes(at, bytes, model); !r) return r;
    // What's stored there says linkreg 1, which flows and so isn't taken mid-flow.
    return e.set_register_value("linkreg", plus(4), plus(10), 1);
  });
  REQUIRE_MESSAGE(patched, (patched ? "" : patched.error().message));
  model.apply(e.changes());
  auto disassembled = e.step("Disassemble", [&]() -> Result<void> {
    program::AddressSet within;
    within.add(at, plus(7));
    auto made = e.disassemble(at, model, &within, true);
    if (!made) return std::unexpected(made.error());
    return {};
  });
  REQUIRE_MESSAGE(disassembled, (disassembled ? "" : disassembled.error().message));
  model.apply(e.changes());
  CHECK(model.code_unit_text(at) == "ori r0,r0,0x0");
  CHECK_FALSE(model.is_instruction(plus(4)));
  const program::Register* linkreg = copy.program->registers().find("linkreg");
  REQUIRE(linkreg != nullptr);
  // The failed parse's context (linkreg 0, the default) is stored at its address, the rest kept.
  const auto failed = model.register_context().stored(*contextreg, plus(4));
  REQUIRE(failed);
  CHECK(failed->as(*linkreg).unsigned_value() == 0);
  const auto after = model.register_context().stored(*linkreg, plus(5));
  REQUIRE(after);
  CHECK(after->unsigned_value() == 1);
}


TEST_CASE("a program a Ghidra before 12.0 saved is refused with what to do about it") {
  // Its symbol table as an older Ghidra keeps it: schema version 4 (Ghidra 12 upgrades it as it
  // opens the program; Geryon doesn't).
  Copy copy;
  copy.prepare = [](const std::filesystem::path& item) {
    auto w = db::Writer::open(item);
    REQUIRE(w);
    REQUIRE((*w)->begin());
    const db::TableInfo* symbols = (*w)->find_table("Symbols");
    REQUIRE(symbols != nullptr);
    db::Schema older = symbols->schema;
    older.version = 4;
    REQUIRE((*w)->delete_table("Symbols"));
    REQUIRE((*w)->create_table("Symbols", older));
    REQUIRE((*w)->commit("older"));
    REQUIRE((*w)->save(item));
  };
  // Copy::open requires the program to open: the database is read here as it does.
  const auto& install = test::real_ghidra();
  const char* env = std::getenv("GERYON_CORPUS_DIR");
  const std::filesystem::path corpus = env != nullptr ? std::filesystem::path(env) : std::filesystem::path(std::getenv("HOME")) / "geryon-corpus";
  const std::filesystem::path gpr = corpus / "projects/ghidra-12.2-8ca90770/programs-xtensa-elf-4fd76447.gpr";
  if (!install || !std::filesystem::exists(gpr)) return;
  auto locator = project::Locator::from_path(gpr);
  REQUIRE(locator);
  auto project = project::Project::open(*locator);
  REQUIRE(project);
  auto found = (*project)->file_system("idata")->item("/programs-xtensa-elf-4fd76447/O2g", "strings.o");
  REQUIRE(found);
  const std::filesystem::path item = copy.dir.path() / found->data_dir.filename();
  std::filesystem::copy(found->data_dir, item, std::filesystem::copy_options::recursive);
  copy.prepare(item);
  auto opened = db::Database::open(item, {});
  REQUIRE(opened);
  auto registry = lang::LanguageRegistry::scan(install->root / "Ghidra" / "Processors");
  REQUIRE(registry);
  std::string message;
  auto read = program::Program::open(std::move(*opened), "strings.o", *registry, *install->profile);
  if (!read) {
    message = read.error().message;
  } else {
    auto listed = listing::ListingModel::open(**read, listing::ListingModel::default_config(**read));
    REQUIRE_FALSE(listed);
    message = listed.error().message;
  }
  CHECK(message.find("it was saved by a Ghidra older than 12.0 (its symbol table is version 4)") != std::string::npos);
  CHECK(message.find("open it in Ghidra 12 and save it there first") != std::string::npos);
}

TEST_CASE("{@symbol} names a symbol by its namespace path, so a label whose own name holds \"::\" isn't found by it, as NamespaceUtils.getSymbols") {
  // DWARF's frame labels are named "fde_.debug_frame::0000003c", in the global namespace: Ghidra
  // reads the annotation's text as namespace fde_.debug_frame, symbol 0000003c, finds none, and
  // fixupAnnotations leaves it as it was.
  Copy copy;
  if (!copy.open("programs-mips-elf-1adbeb3c", "/programs-mips-elf-1adbeb3c/O2g-exe/vectors")) return;
  const listing::ListingModel& model = *copy.model;
  const program::Symbol* fde = nullptr;
  const program::Symbol* plain = nullptr;
  for (const program::Symbol& s : model.symbols().all()) {
    const std::string name = model.symbols().name(s);
    if (fde == nullptr && s.parent == 0 && name.starts_with("fde_.debug_frame::")) fde = &s;
    if (plain == nullptr && s.parent == 0 && s.address.valid() && name.find("::") == std::string::npos && name.find(' ') == std::string::npos &&
        !name.empty() && std::ranges::count_if(model.symbols().all(), [&](const program::Symbol& o) { return model.symbols().name(o) == name; }) == 1) {
      plain = &s;
    }
  }
  REQUIRE(fde != nullptr);
  REQUIRE(plain != nullptr);
  const program::Address at = fde->address;
  const std::string named = "{@symbol " + model.symbols().name(*fde) + "} zeta";
  CHECK(model.fixup_comment(named, at) == named);
  // One name of one symbol still becomes its address.
  CHECK(model.fixup_comment("{@symbol " + model.symbols().name(*plain) + "}", at) != "{@symbol " + model.symbols().name(*plain) + "}");
}

TEST_CASE("Apply Enum's references take the instruction's constant hash, so two operands of a value its p-code keeps once end with the last one's, as EquateDB.addReference; they show the enum's names") {
  // rlwimi r12,r8,0x0,0x0,0xa: SH and MB are both 0, a constant PowerPC's p-code has once.
  // EquateDB.addReference hashes it (DynamicHash.calcConstantHash) and EquateManager first drops a
  // reference of the same hash at the address, whatever its operand: MB's takes SH's place.
  Copy copy;
  if (!copy.open("programs-powerpc-elf-0f12796c", "/programs-powerpc-elf-0f12796c/O2g/tail_calls.o")) return;
  const program::Function* f = nullptr;
  for (const program::Function& g : copy.model->functions().all()) {
    if (f == nullptr && !g.external && copy.model->is_instruction(g.entry)) f = &g;
  }
  REQUIRE(f != nullptr);
  const std::string at = program::ghidra_address_string(f->entry, {}, true);
  const std::string end = program::ghidra_address_string(program::Address{f->entry.space, f->entry.offset + 3}, {}, true);
  auto changes = changeset::from_json(R"({"changeset": 1, "label": "enum", "items": [)"
                                      R"({"op": "patch", "address": ")" + at + R"(", "hex": "510c0014", "code": "assembler", "record": false},)"
                                      R"({"op": "type_define", "kind": "enum", "path": "/T/E", "length": 4, "values": [{"name": "ZERO", "value": 0}, {"name": "TEN", "value": 10}]},)"
                                      R"({"op": "equate_apply_enum", "address": ")" + at + R"(", "end": ")" + end + R"(", "type": "/T/E", "sub_operands": true}]})");
  REQUIRE_MESSAGE(changes, (changes ? "" : changes.error().to_string()));
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  target.reopen_model = [&]() -> Result<listing::ListingModel*> {
    auto opened = listing::ListingModel::open(*copy.program, listing::ListingModel::default_config(*copy.program));
    if (!opened) return std::unexpected(opened.error());
    copy.model = std::move(*opened);
    copy.editor->use_model(copy.model.get());
    return copy.model.get();
  };
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  auto applied = changeset::apply(target, *changes, options);
  REQUIRE_MESSAGE(applied, (applied ? "" : applied.error().to_string()));
  // The operands show the enum's names for its equates (Equate.getDisplayName), SH its own value.
  CHECK(copy.model->code_unit_text(f->entry) == "rlwimi r12,r8,0x0,ZERO,TEN");
  // The equates on its operands: ZERO's on MB (3) alone, TEN's on ME (4).
  std::vector<std::pair<int, std::string>> on;
  auto equates = copy.program->equates();
  REQUIRE(equates);
  for (const program::Equate& e : *equates) {
    for (const program::EquateRef& r : e.refs) {
      if (r.address == f->entry) on.emplace_back(r.operand, e.name);
    }
  }
  std::ranges::sort(on);
  REQUIRE(on.size() == 2);
  CHECK(on[0].first == 3);
  CHECK(on[1].first == 4);
}

TEST_CASE("an annotation finds a symbol by its stored name, or a default one by the name getSymbolForDynamicName parses; a thunk's borrowed name is neither") {
  // SymbolManager.getSymbols(name, namespace): a default thunk ("realloc" at its PLT entry) has no
  // stored name, and "realloc" isn't a dynamic name, so {@var x realloc} names no function and
  // fixupAnnotations leaves it; "FUN_<address>" finds the default function there.
  Copy copy;
  if (!copy.open("programs-arm-linux-gnueabihf-2a2c70aa", "/programs-arm-linux-gnueabihf-2a2c70aa/O2s/heap_lists")) return;
  const listing::ListingModel& model = *copy.model;
  const program::SymbolTable& symbols = model.symbols();
  const program::Function* thunk = nullptr;
  const program::Function* plain = nullptr;
  for (const program::Function& f : model.functions().all()) {
    const program::Symbol* s = f.symbol;
    if (s == nullptr || s->source != symbols.default_source || f.external) continue;
    const std::string name = symbols.name(*s);
    const bool is_thunk = symbols.thunked(f.id).has_value();
    if (thunk == nullptr && is_thunk && name.find('_') == std::string::npos) thunk = &f;
    if (plain == nullptr && !is_thunk && name.starts_with("FUN_")) plain = &f;
  }
  REQUIRE(thunk != nullptr);
  const std::string borrowed = symbols.name(*thunk->symbol);
  const program::Address at = thunk->entry;
  for (const std::string& text : {"{@var x " + borrowed + "}", "{@symbol " + borrowed + "}"}) CHECK(model.fixup_comment(text, at) == text);
  if (plain != nullptr) {
    const std::string name = symbols.name(*plain->symbol);
    CHECK(model.fixup_comment("{@symbol " + name + "}", at) == "{@symbol " + program::ghidra_address_string(plain->entry, {}, true) + "}");
  }
}

TEST_CASE("Clear Flow and Repair starts a flow's destination with the context its source flows to it, as repairFlowContextFrom seeds DisassembleCommand") {
  // ARM Thumb: cbnz at 1068a goes to 106a4, which a patch has put inside bic.w at 106a2. Clearing
  // the flow from 1069e clears it and its context (TMode); the repair disassembles 106a4 again from
  // the cbnz's context (Thumb), not from what's left stored there (ARM, the default).
  Copy copy;
  if (!copy.open("programs-arm-linux-gnueabihf-2a2c70aa", "/programs-arm-linux-gnueabihf-2a2c70aa/O2s/heap_lists")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  listing::ListingModel& m = *copy.model;
  const auto at = [&](std::uint64_t offset) { return program::Address{copy.program->addresses().default_space(), offset}; };
  REQUIRE(m.code_unit_text(at(0x1068a)) == "cbnz r1,LAB_000106a4");
  auto patched = applier.apply(item("patch", {{"address", text(at(0x106a2).str())}, {"hex", Value::bytes({0x28, 0xea, 0xd5, 0x62})}, {"code", text("assembler")}, {"record", Value::boolean(false)}}));
  REQUIRE_MESSAGE(patched, (patched ? "" : patched.error().message));
  REQUIRE(m.code_unit_text(at(0x106a2)).starts_with("bic.w"));
  auto done = applier.apply(item("clear_flow", {{"address", text(at(0x1069e).str())}, {"data", Value::boolean(false)}, {"labels", Value::boolean(false)}, {"repair", Value::boolean(true)}}));
  REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
  CHECK(m.code_unit_text(at(0x106a4)) == "str r5,[r2,#0x2c]");
}

TEST_CASE("a block takes its delay slot's depth from the slot's bytes and the next instruction as the slot, as SimpleBlockModel's getDelaySlotDepth and getNext do") {
  // MIPS: a 5-byte assembler patch at 100b4 leaves j there and no instruction in its delay slot.
  // getDelaySlotDepth parses the slot's bytes (one instruction), and getNext takes the next
  // instruction in the listing (100bc) as the slot, so Clear Flow from 10058 goes on through it.
  Copy copy;
  if (!copy.open("programs-mips-elf-1adbeb3c", "/programs-mips-elf-1adbeb3c/O0g/stack_frames.o")) return;
  Target target{*copy.editor, *copy.program, copy.model.get(), {}, {}, {}, {}};
  ApplyOptions options;
  options.steps = ApplyOptions::Steps::Each;
  Applier applier(target, options);
  listing::ListingModel& m = *copy.model;
  const auto at = [&](std::uint64_t offset) { return program::Address{copy.program->addresses().default_space(), offset}; };
  auto patched = applier.apply(item("patch", {{"address", text(at(0x100b4).str())}, {"hex", Value::bytes({0x08, 0xf2, 0xe0, 0x63, 0x6f})}, {"code", text("assembler")}, {"record", Value::boolean(false)}}));
  REQUIRE_MESSAGE(patched, (patched ? "" : patched.error().message));
  REQUIRE(m.code_unit_text(at(0x100b4)).starts_with("j "));
  REQUIRE_FALSE(m.is_instruction(at(0x100b8)));
  REQUIRE(m.is_instruction(at(0x100bc)));
  auto done = applier.apply(item("clear_flow", {{"address", text(at(0x10058).str())}, {"data", Value::boolean(true)}, {"labels", Value::boolean(false)}, {"repair", Value::boolean(true)}}));
  REQUIRE_MESSAGE(done, (done ? "" : done.error().message));
  CHECK_FALSE(m.is_instruction(at(0x100b4)));
  CHECK_FALSE(m.is_instruction(at(0x100bc)));
  CHECK_FALSE(m.is_instruction(at(0x10110)));
}
