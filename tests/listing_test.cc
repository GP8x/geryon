#include <doctest/doctest.h>

#include <algorithm>

#include "geryon/compat/compat.hh"
#include "geryon/listing/format.hh"
#include "geryon/listing/layout.hh"
#include "geryon/program/markup.hh"

using namespace geryon;
using namespace geryon::listing;

TEST_CASE("listing formats: the CodeBrowser's defaults from the profile") {
  for (const compat::Profile& p : compat::profiles()) {
    CAPTURE(p.ghidra_version);
    const Formats f = Formats::defaults(p);
    // Every model has rows, and the code unit format has Ghidra's address/bytes/mnemonic row.
    for (const FormatModel& m : f.models) CHECK_FALSE(m.rows.empty());
    bool found = false;
    for (const RowSpec& row : f[Formats::CodeUnit].rows) {
      std::vector<std::string> names;
      for (const FieldSpec& fs : row.fields) names.push_back(fs.name);
      if (std::ranges::find(names, "Mnemonic") != names.end()) {
        found = true;
        CHECK(std::ranges::find(names, "Address") != names.end());
        CHECK(std::ranges::find(names, "Operands") != names.end());
      }
    }
    CHECK(found);
  }
}

TEST_CASE("listing options: typed values and custom options' saved state") {
  const Options o = Options::defaults(compat::profiles().back());
  CHECK(o.integer("Format Code.Lines Before Labels", -1) == 1);
  CHECK(o.boolean("Format Code.Show Function Plates", false));
  CHECK(o.text("XREFs Field.Delimiter", "?") == ", ");
  CHECK(o.state("Operands Field.Display Namespace", "showNonLocalNamespace") == "true");
  CHECK(o.state("Operands Field.Display Namespace", "localPrefix") == "local::");
  CHECK(o.state("EOL Comments Field.Auto Comments", "extraCommentAutoData") == "DEFAULT");
  CHECK_FALSE(o.state("Operands Field.Display Namespace", "nothing").has_value());
  CHECK(o.integer("No Such Option", 7) == 7);

  Options mine = o;
  mine.set("Format Code.Lines Before Labels", "3");
  CHECK(mine.integer("Format Code.Lines Before Labels", -1) == 3);
}

TEST_CASE("listing options: assigned as Ghidra's options are named, custom options' entries too") {
  Options o = Options::defaults(compat::profiles().back());
  CHECK(o.assign("XREFs Field.Group by Function=true"));
  CHECK(o.boolean("XREFs Field.Group by Function", false));
  CHECK(o.assign("Address Field.Address Display Options/ShowBlockName=true"));
  CHECK(o.state("Address Field.Address Display Options", "ShowBlockName") == "true");
  CHECK(o.assign("Operands Field.Display Namespace/localPrefix=here::"));
  CHECK(o.state("Operands Field.Display Namespace", "localPrefix") == "here::");
  CHECK_FALSE(o.assign("no equals sign"));
  CHECK_FALSE(o.assign("Operands Field.Display Namespace/noSuchEntry=1"));
}

TEST_CASE("templates: simplified as the Templates options say (TemplateSimplifier)") {
  const std::string name = "map<std::string,std::vector<int>>::find";
  // The defaults: a template longer than 10 characters shows as <>.
  CHECK(program::simplify_template(name) == "map<>::find");
  CHECK(program::simplify_template("vector<int>::at") == "vector<int>::at");
  program::TemplateOptions t;
  t.enabled = false;
  CHECK(program::simplify_template(name) != program::simplify_template(name, t));
  CHECK(program::simplify_template(name, t) == name);
  t = {};
  t.min_length = 40;
  CHECK(program::simplify_template(name, t) == name);
  // One level shown: the inner template simplified, the outer cut in the middle past 20.
  t = {};
  t.depth = 1;
  CHECK(program::simplify_template("pair<a,vector<int>>", t) == "pair<a,vector<int>>");
  t.max_length = 6;
  CHECK(program::simplify_template("pair<abcdef,ghijkl>", t) == "pair<abc...jkl>");
}

TEST_CASE("string labels: as long as Maximum Length of String in Default Labels says") {
  const std::u32string text = U"Hello, world";
  CHECK(program::make_string_label("s_", text) == "s_Hello,_world");
  CHECK(program::make_string_label("s_", text, 5) == "s_Hello");
}

TEST_CASE("fields: text as the oracle records it, before wrapping") {
  Field packed;
  packed.flow = Field::Flow::Packed;
  packed.elements = {Element("f3 ", Style::Bytes), Element("0f ", Style::Bytes), Element("1e", Style::Bytes)};
  CHECK(packed.text() == "f3 0f 1e");

  Field lines;
  lines.flow = Field::Flow::Lines;
  lines.max_lines = 1;  // a vertical field keeps lines past its maximum
  lines.elements = {Element("__DT_INIT", Style::Label), Element("_init", Style::LabelPrimary)};
  CHECK(lines.text() == "__DT_INIT\n_init");

  Field plate = lines;
  plate.recorded_text = "";  // a default plate records no comment text
  CHECK(plate.text().empty());

  Element runs;
  runs.runs = {{"RAX", Style::Register}, {"=>", Style::Separator}, {"entry", Style::Label}};
  CHECK(runs.text() == "RAX=>entry");
}

TEST_CASE("formats: edits keep a row's fields side by side") {
  Formats f = Formats::defaults(compat::profiles().back());
  const auto names = [&](int row) {
    std::vector<std::string> out;
    for (const FieldSpec& spec : f[Formats::Variable].rows[static_cast<std::size_t>(row)].fields) out.push_back(spec.name);
    return out;
  };
  const auto contiguous = [&] {
    for (const RowSpec& row : f[Formats::Variable].rows) {
      int x = 0;
      for (const FieldSpec& spec : row.fields) {
        if (spec.x != x) return false;
        x += spec.width;
      }
    }
    return true;
  };
  CHECK(contiguous());  // the defaults are, too
  const std::string name = names(0)[2];
  f.set_width(Formats::Variable, 0, 2, 200);
  CHECK(f[Formats::Variable].rows[0].fields[2].width == 200);
  CHECK(contiguous());
  f.set_width(Formats::Variable, 0, 2, 1);  // a floor
  CHECK(f[Formats::Variable].rows[0].fields[2].width == kMinimumFieldWidth);

  // A move's column counts after the field has left, as moveFactory's.
  f.move_field(Formats::Variable, 0, 2, 0, 4);
  CHECK(names(0)[4] == name);
  CHECK(contiguous());
  f.insert_row(Formats::Variable, 1);
  f.move_field(Formats::Variable, 0, 4, 1, 0);
  CHECK(names(1) == std::vector<std::string>{name});
  CHECK(f[Formats::Variable].rows[1].fields[0].x == 0);
  CHECK(contiguous());
  f.insert_field(Formats::Variable, 1, 1, {"Spacer", 0, 30, true});
  CHECK(f[Formats::Variable].rows[1].fields[1].x == kMinimumFieldWidth);
  f.remove_field(Formats::Variable, 1, 0);
  CHECK(names(1) == std::vector<std::string>{"Spacer"});
  CHECK(f[Formats::Variable].rows[1].fields[0].x == 0);
  f.set_enabled(Formats::Variable, 1, 0, false);
  CHECK_FALSE(f[Formats::Variable].rows[1].fields[0].enabled);
  f.remove_row(Formats::Variable, 1);
  CHECK(f[Formats::Variable].rows.size() == 1);

  // Out of range: nothing happens.
  const Formats before = f;
  f.move_field(Formats::Variable, 0, 99, 0, 0);
  f.move_field(Formats::Variable, 9, 0, 0, 0);
  f.remove_field(Formats::Variable, 0, -1);
  f.remove_row(Formats::Variable, 9);
  f.insert_field(Formats::Variable, 0, 99, {"Spacer", 0, 30, true});
  CHECK(f.to_toml("x") == before.to_toml("x"));
}

TEST_CASE("formats: as Ghidra's field header edits them") {
  Formats f;
  f.models[Formats::CodeUnit].rows.push_back({{{"Mnemonic", 0, 100}, {"Spacer", 100, 50}}});
  // A spacer's text goes with the layout.
  f.set_text(Formats::CodeUnit, 0, 1, "|");
  CHECK(f[Formats::CodeUnit].rows[0].fields[1].text == "|");
  auto back = Formats::parse_toml(f.to_toml("Mine"), f, "mine.toml");
  REQUIRE(back);
  CHECK(back->second[Formats::CodeUnit].rows[0].fields[1].text == "|");
  // Layouts are shared files: bad ones are errors, however they're bad.
  for (const char* bad : {"[[[", "[!]", "[.a]", "not toml", "[[model]]\nname = 3\n"}) {
    CAPTURE(bad);
    CHECK_FALSE(Formats::parse_toml(bad, f, "bad.toml"));
  }
  // Add All brings what's missing to the front, and no spacers; a field it has stays one.
  f.add_all_fields(Formats::CodeUnit);
  int mnemonics = 0, spacers = 0;
  for (const FieldSpec& field : f[Formats::CodeUnit].rows[0].fields) {
    mnemonics += field.name == "Mnemonic" ? 1 : 0;
    spacers += field.name == "Spacer" ? 1 : 0;
  }
  CHECK(mnemonics == 1);
  CHECK(spacers == 1);
  CHECK(f[Formats::CodeUnit].rows[0].fields.size() == available_fields(Formats::CodeUnit).size());
  // Removing all empties the rows and keeps them.
  f.insert_row(Formats::CodeUnit, 1);
  f.remove_all_fields(Formats::CodeUnit);
  CHECK(f[Formats::CodeUnit].rows.size() == 2);
  CHECK(f[Formats::CodeUnit].rows[0].fields.empty());
  // A format has between one row and twelve.
  for (int i = 0; i < 20; ++i) f.insert_row(Formats::CodeUnit, 0);
  CHECK(f[Formats::CodeUnit].rows.size() == kMaximumRows);
  for (int i = 0; i < 20; ++i) f.remove_row(Formats::CodeUnit, 0);
  CHECK(f[Formats::CodeUnit].rows.size() == 1);
}

TEST_CASE("layouts: built-ins, files and what each format can hold") {
  const Formats defaults = Formats::defaults(compat::profiles().back());
  const auto builtin = builtin_layouts(defaults);
  REQUIRE(builtin.size() == 4);
  CHECK(builtin[0].id == "ghidra");
  CHECK(builtin[0].formats.to_toml("x") == defaults.to_toml("x"));
  // Tight has the same fields, in with the address column: what lined up with it still does.
  CHECK(builtin[1].id == "tight");
  const auto x_of = [](const Formats& f, Formats::Model m, std::string_view name) {
    for (const RowSpec& row : f[m].rows) {
      for (const FieldSpec& spec : row.fields) {
        if (spec.name == name) return spec.x;
      }
    }
    return -1;
  };
  const Formats& tight = builtin[1].formats;
  const int moved = x_of(defaults, Formats::CodeUnit, "Mnemonic") - x_of(tight, Formats::CodeUnit, "Mnemonic");
  CHECK(moved > 0);
  CHECK(x_of(defaults, Formats::CodeUnit, "Label") - x_of(tight, Formats::CodeUnit, "Label") == moved);
  CHECK(x_of(defaults, Formats::Function, "Function Signature") - x_of(tight, Formats::Function, "Function Signature") == moved);
  CHECK(x_of(defaults, Formats::Variable, "Variable Location") - x_of(tight, Formats::Variable, "Variable Location") == moved);
  const auto has = [](const Formats& f, Formats::Model m, std::string_view name) {
    for (const RowSpec& row : f[m].rows) {
      for (const FieldSpec& spec : row.fields) {
        if (spec.name == name) return true;
      }
    }
    return false;
  };
  CHECK(has(defaults, Formats::CodeUnit, "Bytes"));
  CHECK(has(builtin[1].formats, Formats::CodeUnit, "Bytes"));
  CHECK_FALSE(has(builtin[2].formats, Formats::CodeUnit, "Bytes"));
  CHECK_FALSE(has(builtin[3].formats, Formats::CodeUnit, "Bytes"));

  // A file gives the same formats back, a disabled field included.
  Formats mine = defaults;
  mine.set_width(Formats::CodeUnit, 4, 3, 77);
  mine.set_enabled(Formats::Function, 0, 3, false);
  mine.insert_row(Formats::Array, 1);
  auto back = Formats::parse_toml(mine.to_toml("Mine"), defaults, "mine.toml");
  REQUIRE(back);
  CHECK(back->first == "Mine");
  CHECK(back->second.to_toml("Mine") == mine.to_toml("Mine"));
  CHECK(back->second[Formats::CodeUnit].rows[4].fields[3].width == 77);
  CHECK_FALSE(back->second[Formats::Function].rows[0].fields[3].enabled);

  CHECK_FALSE(Formats::parse_toml("[layout]\nname = 1\n", defaults, "f"));
  CHECK_FALSE(Formats::parse_toml("not toml [", defaults, "f"));
  CHECK_FALSE(Formats::parse_toml("[[model]]\nname = \"Plate\"\n", defaults, "f"));

  const auto fields = available_fields(Formats::Function);
  CHECK(std::ranges::find(fields, "Function Signature") != fields.end());
  CHECK(std::ranges::find(fields, "Spacer") != fields.end());
  CHECK(std::ranges::find(fields, "Mnemonic") == fields.end());
}
TEST_CASE("layouts: the address column fitted to a program's addresses, what lines up with it moved in as far") {
  const Formats defaults = Formats::defaults(compat::profiles().back());
  const auto field = [](const Formats& f, Formats::Model m, std::string_view name) {
    for (const RowSpec& row : f[m].rows) {
      for (const FieldSpec& spec : row.fields) {
        if (spec.name == name) return spec;
      }
    }
    return FieldSpec{};
  };
  const int wide = field(defaults, Formats::CodeUnit, "Address").width;
  REQUIRE(wide > 62);
  const Formats fitted = fit_address_column(defaults, 62);
  CHECK(field(fitted, Formats::CodeUnit, "Address").width == 62);
  CHECK(field(fitted, Formats::OpenData, "Address").width == 62);
  CHECK(field(fitted, Formats::Array, "Address").width == 62);
  const int given = wide - 62;
  for (const auto& [m, name] : std::initializer_list<std::pair<Formats::Model, std::string_view>>{
           {Formats::CodeUnit, "Bytes"}, {Formats::CodeUnit, "Mnemonic"}, {Formats::CodeUnit, "Label"}, {Formats::CodeUnit, "Pre-Comment"},
           {Formats::Plate, "Plate Comment"}, {Formats::Function, "Function Signature"}, {Formats::Variable, "Variable Location"}}) {
    CAPTURE(name);
    CHECK(field(defaults, m, name).x - field(fitted, m, name).x == given);
  }
  // Never wider: a column already narrow enough is left as it is.
  CHECK(fit_address_column(defaults, wide + 40).to_toml("x") == defaults.to_toml("x"));
}

TEST_CASE("layouts: a function graph's blocks keep Ghidra's widths, the address and mnemonic columns as wide as asked so neither is cut") {
  const Formats defaults = Formats::defaults(compat::profiles().back());
  const auto row_of = [](const Formats& f) -> const std::vector<FieldSpec>* {
    for (const RowSpec& row : f[Formats::CodeUnit].rows) {
      if (std::ranges::any_of(row.fields, [](const FieldSpec& s) { return s.name == "Address"; })) return &row.fields;
    }
    return nullptr;
  };
  const auto field = [](const std::vector<FieldSpec>& row, std::string_view name) {
    const auto it = std::ranges::find(row, name, &FieldSpec::name);
    return it != row.end() ? *it : FieldSpec{};
  };
  // Ghidra's vertex widths: 50 for the address, 37 for the mnemonic.
  const Formats as_ghidra = graph_formats(defaults);
  const std::vector<FieldSpec>* ghidra = row_of(as_ghidra);
  REQUIRE(ghidra != nullptr);
  CHECK(field(*ghidra, "Address").width == 50);
  CHECK(field(*ghidra, "Mnemonic").width == 37);
  // Eight digits and a character and a half want 62: the column grows, the rest moved along.
  const Formats fitted = graph_formats(defaults, {}, {.address = 62});
  const std::vector<FieldSpec>* wide = row_of(fitted);
  REQUIRE(wide != nullptr);
  CHECK(field(*wide, "Address").width == 62);
  CHECK(field(*wide, "Mnemonic").x - field(*ghidra, "Mnemonic").x == 12);
  CHECK(field(*wide, "Operands").x - field(*ghidra, "Operands").x == 12);
  // ENDBR64 wants 46: the mnemonic grows too, the operands after both.
  const Formats both = graph_formats(defaults, {}, {.address = 62, .mnemonic = 46});
  const std::vector<FieldSpec>* wider = row_of(both);
  REQUIRE(wider != nullptr);
  CHECK(field(*wider, "Mnemonic").width == 46);
  CHECK(field(*wider, "Mnemonic").x == field(*wide, "Mnemonic").x);
  CHECK(field(*wider, "Operands").x - field(*ghidra, "Operands").x == 12 + 9);
  // Never narrower than Ghidra's.
  const Formats narrow = graph_formats(defaults, {}, {.address = 30, .mnemonic = 20});
  REQUIRE(row_of(narrow) != nullptr);
  CHECK(field(*row_of(narrow), "Address").width == 50);
  CHECK(field(*row_of(narrow), "Mnemonic").width == 37);
}

