#include "geryon/listing/format.hh"

#include <map>

#include "geryon/base/toml.hh"

#include <algorithm>
#include <charconv>
#include <sstream>

#include "geryon/compat/compat.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::listing {

Formats Formats::defaults(const compat::Profile& profile) {
  static constexpr std::array<std::string_view, Count> kNames = {
      "Address Break", "Plate", "Function", "Variable", "Instruction/Data", "Open Data", "Array"};
  Formats f;
  for (int m = 0; m < Count; ++m) f.models[m].name = kNames[m];
  for (const compat::ListingFormat& lf : profile.listing_formats) {
    for (int m = 0; m < Count; ++m) {
      if (lf.name != kNames[m]) continue;
      for (const compat::ListingRow& lr : lf.rows) {
        RowSpec row;
        for (const compat::ListingField& field : lr.fields) {
          row.fields.push_back({std::string(field.field), field.x, field.width, field.enabled});
        }
        f.models[m].rows.push_back(std::move(row));
      }
    }
  }
  return f;
}

namespace {

std::vector<FieldSpec>* row_of(Formats& f, Formats::Model m, int row) {
  auto& rows = f.models[m].rows;
  return row >= 0 && static_cast<std::size_t>(row) < rows.size() ? &rows[static_cast<std::size_t>(row)].fields : nullptr;
}

/// Row.layoutFields: positions from the widths.
void layout_row(std::vector<FieldSpec>& row) {
  int x = 0;
  for (FieldSpec& f : row) {
    f.x = x;
    x += f.width;
  }
}

}  // namespace

const std::vector<std::string>& default_graph_fields() {
  static const std::vector<std::string> kFields = {"Address", "Mnemonic", "Operands", "Label", "Spacer", "Function Signature", "Variable Type",
                                                   "Variable Location", "Variable Name", "EOL Comment", "Pre-Comment", "Post-Comment", "Plate Comment",
                                                   "Plate", "Function Repeatable Comment", "Variable Comment", "Field Name"};
  return kFields;
}

Formats graph_formats(const Formats& listing, const std::vector<std::string>& fields, GraphWidths least) {
  // FGController.createDefaultFormat's widths; the rest keep the listing's.
  static const std::map<std::string_view, int> kWidths = {{"Address", 50}, {"Mnemonic", 37}, {"Operands", 195}, {"Label", 150}};
  std::map<std::string_view, int> kKept;
  for (const std::string& name : fields.empty() ? default_graph_fields() : fields) {
    const auto w = kWidths.find(name);
    kKept.emplace(name, w != kWidths.end() ? w->second : 0);
  }
  Formats out = listing;
  for (FormatModel& model : out.models) {
    std::vector<RowSpec> rows;
    for (const RowSpec& row : model.rows) {
      RowSpec kept;
      bool something = false;
      for (const FieldSpec& f : row.fields) {
        const auto it = kKept.find(f.name);
        if (it == kKept.end()) continue;
        FieldSpec copy = f;
        if (it->second > 0) copy.width = it->second;
        if (f.name == "Address") copy.width = std::max(copy.width, least.address);
        if (f.name == "Mnemonic") copy.width = std::max(copy.width, least.mnemonic);
        something = something || f.name != "Spacer";
        kept.fields.push_back(std::move(copy));
      }
      if (!something) continue;
      layout_row(kept.fields);
      rows.push_back(std::move(kept));
    }
    if (rows.empty()) rows.emplace_back();
    model.rows = std::move(rows);
  }
  return out;
}

void Formats::insert_field(Model m, int row, int column, FieldSpec field) {
  auto* r = row_of(*this, m, row);
  if (r == nullptr || column < 0 || static_cast<std::size_t>(column) > r->size()) return;
  r->insert(r->begin() + column, std::move(field));
  layout_row(*r);
}

void Formats::remove_field(Model m, int row, int column) {
  auto* r = row_of(*this, m, row);
  if (r == nullptr || column < 0 || static_cast<std::size_t>(column) >= r->size()) return;
  r->erase(r->begin() + column);
  layout_row(*r);
}

void Formats::move_field(Model m, int from_row, int from_column, int to_row, int to_column) {
  auto* from = row_of(*this, m, from_row);
  auto* to = row_of(*this, m, to_row);
  if (from == nullptr || to == nullptr || from_column < 0 || static_cast<std::size_t>(from_column) >= from->size()) return;
  // moveFactory's new column counts after the field has left its old place.
  const std::size_t room = to->size() - (from == to ? 1 : 0);
  if (to_column < 0 || static_cast<std::size_t>(to_column) > room) return;
  FieldSpec field = std::move((*from)[static_cast<std::size_t>(from_column)]);
  from->erase(from->begin() + from_column);
  to->insert(to->begin() + to_column, std::move(field));
  layout_row(*from);
  layout_row(*to);
}

void Formats::set_width(Model m, int row, int column, int width) {
  auto* r = row_of(*this, m, row);
  if (r == nullptr || column < 0 || static_cast<std::size_t>(column) >= r->size()) return;
  (*r)[static_cast<std::size_t>(column)].width = std::max(width, kMinimumFieldWidth);
  layout_row(*r);
}

void Formats::set_enabled(Model m, int row, int column, bool enabled) {
  auto* r = row_of(*this, m, row);
  if (r == nullptr || column < 0 || static_cast<std::size_t>(column) >= r->size()) return;
  (*r)[static_cast<std::size_t>(column)].enabled = enabled;
}

void Formats::set_text(Model m, int row, int column, std::string text) {
  auto* r = row_of(*this, m, row);
  if (r == nullptr || column < 0 || static_cast<std::size_t>(column) >= r->size()) return;
  (*r)[static_cast<std::size_t>(column)].text = std::move(text);
}

void Formats::add_all_fields(Model m) {
  if (models[m].rows.empty()) models[m].rows.emplace_back();
  // Ghidra adds them by class name, which is the fields' own order but for Stack Depth, whose
  // class lives in another package.
  std::vector<std::string> names = available_fields(m);
  std::ranges::stable_partition(names, [](const std::string& name) { return name == "Stack Depth"; });
  for (const std::string& name : names) {
    if (name == "Spacer") continue;
    bool used = false;
    for (const RowSpec& row : models[m].rows) {
      used = used || std::ranges::any_of(row.fields, [&](const FieldSpec& f) { return f.name == name; });
    }
    if (!used) insert_field(m, 0, 0, {name, 0, kDefaultFieldWidth, true});
  }
}

void Formats::remove_all_fields(Model m) {
  for (RowSpec& row : models[m].rows) row.fields.clear();
}

void Formats::insert_row(Model m, int row) {
  auto& rows = models[m].rows;
  if (row < 0 || static_cast<std::size_t>(row) > rows.size() || rows.size() >= kMaximumRows) return;
  rows.insert(rows.begin() + row, RowSpec{});
}

void Formats::remove_row(Model m, int row) {
  auto& rows = models[m].rows;
  if (row < 0 || static_cast<std::size_t>(row) >= rows.size()) return;
  rows.erase(rows.begin() + row);
  if (rows.empty()) rows.emplace_back();
}

std::string Formats::to_toml(std::string_view name) const {
  toml::table root;
  root.insert("layout", toml::table{{"name", std::string(name)}, {"version", 1}});
  toml::array list;
  for (const FormatModel& m : models) {
    toml::array rows;
    for (const RowSpec& row : m.rows) {
      toml::array fields;
      for (const FieldSpec& f : row.fields) {
        toml::table t{{"name", f.name}, {"width", f.width}};
        if (!f.enabled) t.insert("enabled", false);
        if (!f.text.empty()) t.insert("text", f.text);
        fields.push_back(std::move(t));
      }
      rows.push_back(toml::table{{"fields", std::move(fields)}});
    }
    list.push_back(toml::table{{"name", m.name}, {"row", std::move(rows)}});
  }
  root.insert("model", std::move(list));
  std::stringstream out;
  out << "# A listing layout (Geryon). Drop it in the layouts directory to use it.\n" << root << "\n";
  return out.str();
}

Result<std::pair<std::string, Formats>> Formats::parse_toml(std::string_view text, const Formats& base, std::string_view source) {
  const auto bad = [&](const std::string& why) { return fail(Errc::Parse, std::string(source) + ": " + why); };
  toml::table root;
  try {
    root = toml::parse(text, source);
  } catch (const toml::parse_error& e) {
    return bad(std::string(e.description()));
  }
  const std::string name = root["layout"]["name"].value_or(std::string(source));
  const toml::array* list = root["model"].as_array();
  if (list == nullptr) return bad("no [[model]] tables");
  Formats out = base;
  for (const toml::node& node : *list) {
    const toml::table* t = node.as_table();
    if (t == nullptr) return bad("a model must be a table");
    const std::string model = (*t)["name"].value_or(std::string());
    FormatModel* target = nullptr;
    for (FormatModel& m : out.models) {
      if (m.name == model) target = &m;
    }
    if (target == nullptr) continue;  // a model of another version
    const toml::array* rows = (*t)["row"].as_array();
    if (rows == nullptr) return bad(model + " has no rows");
    target->rows.clear();
    for (const toml::node& row_node : *rows) {
      const toml::array* fields = row_node.is_table() ? (*row_node.as_table())["fields"].as_array() : nullptr;
      if (fields == nullptr) return bad(model + ": a row must have fields");
      std::vector<FieldSpec> row;
      for (const toml::node& field : *fields) {
        const toml::table* f = field.as_table();
        const std::string field_name = f != nullptr ? (*f)["name"].value_or(std::string()) : std::string();
        if (field_name.empty()) return bad(model + ": a field must have a name");
        row.push_back({field_name, 0, std::max((*f)["width"].value_or(kDefaultFieldWidth), kMinimumFieldWidth),
                       (*f)["enabled"].value_or(true), (*f)["text"].value_or(std::string())});
      }
      layout_row(row);
      target->rows.push_back({std::move(row)});
    }
  }
  return std::pair{name, std::move(out)};
}

namespace {

/// Takes `width` out of each row's leading spacer, where it's wide enough to give it, so
/// comments and labels stay in line with the code after a column goes.
void narrow_margins(Formats& f, Formats::Model m, int width) {
  for (RowSpec& row : f.models[m].rows) {
    for (FieldSpec& field : row.fields) {
      if (field.name == "Spacer") {
        if (field.width > width) field.width -= width;
        break;
      }
    }
    layout_row(row.fields);
  }
}

void remove_named(Formats& f, Formats::Model m, std::string_view name) {
  for (RowSpec& row : f.models[m].rows) {
    std::erase_if(row.fields, [&](const FieldSpec& field) { return field.name == name; });
    layout_row(row.fields);
  }
}

}  // namespace

std::vector<BuiltinLayout> builtin_layouts(const Formats& defaults) {
  std::vector<BuiltinLayout> out;
  out.push_back({"ghidra", "Ghidra Default", defaults});
  // Ghidra's, with what goes spare on the left taken out: the address column just fits eight
  // digits and a block's name, and what lines up with it moves in by as much.
  constexpr int kSpare = 30;
  Formats tight = defaults;
  for (const Formats::Model m : {Formats::CodeUnit, Formats::OpenData, Formats::Array}) {
    for (RowSpec& row : tight.models[m].rows) {
      for (FieldSpec& field : row.fields) {
        if (field.name == "Address") field.width -= kSpare;
      }
      layout_row(row.fields);
    }
  }
  for (const Formats::Model m : {Formats::Plate, Formats::Function, Formats::Variable, Formats::CodeUnit}) narrow_margins(tight, m, kSpare);
  out.push_back({"tight", "Tight Margins", tight});
  // Without the bytes column, the rest moved in by as much.
  Formats compact = defaults;
  int bytes = 0;
  for (const RowSpec& row : compact[Formats::CodeUnit].rows) {
    for (const FieldSpec& field : row.fields) {
      if (field.name == "Bytes") bytes = field.width;
    }
  }
  remove_named(compact, Formats::CodeUnit, "Bytes");
  remove_named(compact, Formats::OpenData, "Bytes");
  for (const Formats::Model m : {Formats::Plate, Formats::Function, Formats::CodeUnit}) narrow_margins(compact, m, bytes);
  out.push_back({"compact", "Compact", compact});
  // As IDA reads: compact, with labels at the address column's edge.
  Formats ida = compact;
  for (RowSpec& row : ida.models[Formats::CodeUnit].rows) {
    if (row.fields.size() >= 2 && row.fields[0].name == "Spacer" && row.fields[1].name == "Label") {
      row.fields[0].width = 20;
      row.fields[1].width = 400;
      layout_row(row.fields);
    }
  }
  out.push_back({"ida", "IDA-like", ida});
  return out;
}

int widest_address(const program::Program& program) {
  std::size_t widest = 0;
  for (const program::MemoryBlock& b : program.blocks()) {
    if (b.length == 0 || b.start.space == nullptr || b.start.space->show_name) continue;
    const std::optional<std::uint32_t> segment = b.start.space->segmented ? std::optional<std::uint32_t>(b.segment) : std::nullopt;
    widest = std::max({widest, program::ghidra_address_string(b.start, segment, true).size(), program::ghidra_address_string(b.end(), segment, true).size()});
  }
  return static_cast<int>(widest);
}

Formats fit_address_column(const Formats& formats, int width) {
  Formats out = formats;
  int given = 0;  // what the code units' column gave up, for what lines up with it
  for (const Formats::Model m : {Formats::CodeUnit, Formats::OpenData, Formats::Array}) {
    for (RowSpec& row : out.models[m].rows) {
      bool changed = false;
      for (FieldSpec& field : row.fields) {
        if (field.name != "Address" || field.width <= width) continue;
        if (m == Formats::CodeUnit) given = std::max(given, field.width - width);
        field.width = width;
        changed = true;
      }
      if (changed) layout_row(row.fields);
    }
  }
  if (given > 0) {
    for (const Formats::Model m : {Formats::Plate, Formats::Function, Formats::Variable, Formats::CodeUnit}) narrow_margins(out, m, given);
  }
  return out;
}

Options Options::defaults(const compat::Profile& profile) {
  Options o;
  for (const compat::ListingOption& opt : profile.listing_field_options) o.set(opt.name, std::string(opt.value));
  return o;
}

void Options::set(std::string_view name, std::string value) { values_.insert_or_assign(std::string(name), std::move(value)); }

const std::string* Options::find(std::string_view name) const {
  auto it = values_.find(name);
  return it == values_.end() ? nullptr : &it->second;
}

bool Options::boolean(std::string_view name, bool fallback) const {
  const std::string* v = find(name);
  if (v == nullptr) return fallback;
  return *v == "true";
}

int Options::integer(std::string_view name, int fallback) const {
  const std::string* v = find(name);
  if (v == nullptr) return fallback;
  int out = fallback;
  std::from_chars(v->data(), v->data() + v->size(), out);
  return out;
}

std::string Options::text(std::string_view name, std::string_view fallback) const {
  const std::string* v = find(name);
  return v == nullptr ? std::string(fallback) : *v;
}

bool Options::set_state(std::string_view name, std::string_view entry, std::string_view value) {
  const std::string* v = find(name);
  if (v == nullptr) return false;
  std::string xml = *v;
  const std::string needle = "NAME=\"" + std::string(entry) + "\"";
  const std::size_t at = xml.find(needle);
  if (at == std::string::npos) return false;
  const std::size_t end = xml.find("/>", at);
  const std::size_t found = xml.find("VALUE=\"", at);
  if (found == std::string::npos || found > end) return false;
  const std::size_t start = found + 7;
  const std::size_t close = xml.find('"', start);
  if (close == std::string::npos) return false;
  std::string escaped;
  for (const char ch : value) {
    escaped += ch == '<' ? "&lt;" : ch == '>' ? "&gt;" : ch == '"' ? "&quot;" : ch == '&' ? "&amp;" : std::string(1, ch);
  }
  xml.replace(start, close - start, escaped);
  set(name, std::move(xml));
  return true;
}

bool Options::assign(std::string_view text) {
  const std::size_t eq = text.find('=');
  if (eq == std::string_view::npos) return false;
  const std::string_view name = text.substr(0, eq), value = text.substr(eq + 1);
  if (const std::size_t slash = name.find('/'); slash != std::string_view::npos) return set_state(name.substr(0, slash), name.substr(slash + 1), value);
  if (find(name) == nullptr) return false;
  set(name, std::string(value));
  return true;
}

std::optional<std::string> Options::state(std::string_view name, std::string_view entry) const {
  const std::string* v = find(name);
  if (v == nullptr) return std::nullopt;
  const std::string needle = "NAME=\"" + std::string(entry) + "\"";
  const std::size_t at = v->find(needle);
  if (at == std::string::npos) return std::nullopt;
  const std::size_t end = v->find("/>", at);
  const std::size_t value = v->find("VALUE=\"", at);
  if (value == std::string::npos || value > end) return std::nullopt;
  const std::size_t start = value + 7;
  const std::size_t close = v->find('"', start);
  if (close == std::string::npos) return std::nullopt;
  // Saved state escapes XML's specials.
  std::string out;
  for (std::size_t i = start; i < close; ++i) {
    if ((*v)[i] != '&') {
      out += (*v)[i];
      continue;
    }
    const std::size_t semi = v->find(';', i);
    const std::string_view ent = std::string_view(*v).substr(i, semi - i + 1);
    out += ent == "&lt;" ? "<" : ent == "&gt;" ? ">" : ent == "&quot;" ? "\"" : ent == "&apos;" ? "'" : ent == "&amp;" ? "&" : std::string(ent);
    i = semi;
  }
  return out;
}

}  // namespace geryon::listing
