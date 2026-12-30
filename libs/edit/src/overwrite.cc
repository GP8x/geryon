#include "geryon/edit/overwrite.hh"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <optional>

#include <nlohmann/json.hpp>

#include "geryon/edit/editor.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::edit {

namespace {

constexpr std::array<std::string_view, kItemStates> kNames = {"analysis", "imported", "ai_unreviewed", "ai_reviewed", "human"};

std::string_view trimmed(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front())) != 0) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back())) != 0) s.remove_suffix(1);
  return s;
}

}  // namespace

const OverwriteRow& OverwritePolicy::row(OverwriteWriter writer, std::string_view analyzer) const {
  if (const auto it = analyzers.find(analyzer); it != analyzers.end()) return it->second;
  if (writer == OverwriteWriter::Ai) return ai;
  return writer == OverwriteWriter::DebugInfo ? debug_info : analysis;
}

std::optional<ItemState> item_state_named(std::string_view name) {
  const auto it = std::ranges::find(kNames, name);
  if (it == kNames.end()) return std::nullopt;
  return static_cast<ItemState>(it - kNames.begin());
}

std::string_view item_state_name(ItemState state) { return kNames[static_cast<std::size_t>(state)]; }

bool parse_analyzer_row(std::string_view text, OverwritePolicy& policy) {
  const std::size_t colon = text.rfind(':');
  if (colon == std::string_view::npos) return false;
  const std::string_view name = trimmed(text.substr(0, colon));
  if (name.empty()) return false;
  OverwriteRow row;
  std::string_view rest = text.substr(colon + 1);
  while (!trimmed(rest).empty()) {
    const std::size_t comma = rest.find(',');
    const std::string_view part = trimmed(rest.substr(0, comma));
    if (!part.empty()) {
      const auto state = item_state_named(part);
      if (!state) return false;
      row.may[static_cast<std::size_t>(*state)] = true;
    }
    if (comma == std::string_view::npos) break;
    rest.remove_prefix(comma + 1);
  }
  policy.analyzers.insert_or_assign(std::string(name), row);
  return true;
}

Result<void> append_overwritten(const std::filesystem::path& file, const std::vector<Overwritten>& values) {
  if (values.empty()) return {};
  std::error_code ec;
  std::filesystem::create_directories(file.parent_path(), ec);
  std::ofstream out(file, std::ios::app);
  if (!out) return fail(Errc::Io, "can't write " + file.string());
  for (const Overwritten& v : values) {
    const nlohmann::json line = {{"kind", v.kind}, {"address", v.address_text}, {"before", v.before}, {"after", v.after},
                                 {"before_source", v.before_source}, {"by", v.by}, {"state", v.state}};
    out << line.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) << '\n';
  }
  return {};
}

Result<std::vector<Overwritten>> read_overwritten(const std::filesystem::path& file) {
  std::vector<Overwritten> out;
  std::ifstream in(file);
  for (std::string line; std::getline(in, line);) {
    const auto json = nlohmann::json::parse(line, nullptr, false);
    if (json.is_discarded() || !json.is_object()) continue;
    Overwritten v;
    v.kind = json.value("kind", "");
    v.address_text = json.value("address", "");
    v.before = json.value("before", "");
    v.after = json.value("after", "");
    v.before_source = json.value("before_source", 0);
    v.by = json.value("by", "");
    v.state = json.value("state", "");
    out.push_back(std::move(v));
  }
  return out;
}

namespace {

nlohmann::json json_of(const Overwritten& v) {
  return {{"kind", v.kind}, {"address", v.address_text}, {"before", v.before}, {"after", v.after}, {"before_source", v.before_source}, {"by", v.by}, {"state", v.state}};
}

std::vector<Overwritten> row_of(std::string_view text, program::Address at) {
  std::vector<Overwritten> out;
  const auto json = nlohmann::json::parse(text, nullptr, false);
  if (json.is_discarded() || !json.is_array()) return out;
  for (const nlohmann::json& e : json) {
    if (!e.is_object()) continue;
    Overwritten v;
    v.kind = e.value("kind", "");
    v.address = at;
    v.address_text = e.value("address", "");
    v.before = e.value("before", "");
    v.after = e.value("after", "");
    v.before_source = e.value("before_source", 0);
    v.by = e.value("by", "");
    v.state = e.value("state", "");
    out.push_back(std::move(v));
  }
  return out;
}

}  // namespace

Result<void> keep_overwritten(Editor& e, const std::vector<Overwritten>& values, int kept) {
  // What an analysis run's view of the program replaced has that view's address spaces: kept at
  // the editor's program's of the same name, or it would make an address map segment of a space
  // that goes with the run.
  const program::Program* program = e.program();
  std::map<program::Address, std::vector<const Overwritten*>> by_address;
  for (const Overwritten& v : values) {
    if (!v.address.valid()) continue;
    program::Address at = v.address;
    if (program != nullptr) {
      at.space = program->addresses().find(v.address.space->name);
      if (at.space == nullptr) continue;
    }
    by_address[at].push_back(&v);
  }
  for (const auto& [at, adding] : by_address) {
    auto now = e.property(at, kOverwrittenMap);
    if (!now) return std::unexpected(now.error());
    nlohmann::json list = nlohmann::json::array();
    if (*now && (*now)->kind == program::PropertyValue::String) {
      const auto parsed = nlohmann::json::parse((*now)->text, nullptr, false);
      if (!parsed.is_discarded() && parsed.is_array()) list = parsed;
    }
    for (const Overwritten* v : adding) list.push_back(json_of(*v));
    // The newest, as many as are kept.
    while (kept > 0 && static_cast<int>(list.size()) > kept) list.erase(list.begin());
    program::PropertyValue value;
    value.map = std::string(kOverwrittenMap);
    value.kind = program::PropertyValue::String;
    value.text = list.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    if (auto r = e.set_property(at, value); !r) return r;
  }
  return {};
}

std::vector<Overwritten> program_overwritten(const program::Program& program) {
  std::vector<Overwritten> out;
  const db::TableInfo* table = program.db().find_table(kOverwrittenTable);
  if (table == nullptr || table->schema.columns.size() != 1 || table->schema.columns[0].type.kind != db::FieldKind::String) return out;
  (void)program.db().scan(*table, [&](const db::Record& row) {
    for (Overwritten& v : row_of(row.values[0].bytes, program.decode(row.key.integer))) out.push_back(std::move(v));
    return true;
  });
  return out;
}

}  // namespace geryon::edit
