#include "geryon/db/layout.hh"

#include <charconv>
#include <optional>

#include <algorithm>

namespace geryon::db {

DatabaseKind database_kind(const Database& db) {
  if (db.find_table("Program") != nullptr) return DatabaseKind::Program;
  if (db.find_table("Data Type Archive") != nullptr) return DatabaseKind::DataTypeArchive;
  if (db.find_table("DataTypeManager") != nullptr) return DatabaseKind::DataTypeFile;
  return DatabaseKind::Other;
}

std::string_view database_kind_name(DatabaseKind kind) {
  switch (kind) {
    case DatabaseKind::Program: return "program";
    case DatabaseKind::DataTypeArchive: return "data type archive";
    case DatabaseKind::DataTypeFile: return "data type archive file";
    case DatabaseKind::Other: return "other";
  }
  return "?";
}

namespace {

// The "DB Version" a program or archive stores in its metadata table.
std::optional<int> stored_version(const Database& db, std::string_view table) {
  const TableInfo* t = db.find_table(table);
  if (t == nullptr) return std::nullopt;
  std::optional<int> version;
  (void)db.scan(*t, [&](const Record& r) {
    if (r.key.bytes != "DB Version" || r.values.empty()) return true;
    int v = 0;
    const std::string& text = r.values[0].bytes;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), v);
    if (error == std::errc{} && end == text.data() + text.size()) version = v;
    return false;
  });
  return version;
}

}  // namespace

WriteGate write_gate(const Database& db, const compat::Profile& profile) {
  using Verdict = WriteGate::Verdict;
  const DatabaseKind kind = database_kind(db);
  const std::string release = "Ghidra " + std::string(profile.ghidra_version);
  if (kind == DatabaseKind::Other) return {Verdict::ReadOnly, "Geryon writes programs and data type archives, and this is neither"};
  // A file archive says its version in its data type manager's table.
  const bool program = kind == DatabaseKind::Program;
  const bool file = kind == DatabaseKind::DataTypeFile;
  const int wanted = program ? profile.program_db_version : file ? profile.data_type_manager_db_version : profile.data_type_archive_db_version;
  const std::optional<int> version = stored_version(db, program ? "Program" : file ? "DataTypeManager" : "Data Type Archive");
  if (!version) return {Verdict::ReadOnly, "it doesn't say which version it is"};
  if (*version > wanted) {
    return {Verdict::ReadOnly, "it was saved by a newer Ghidra (database version " + std::to_string(*version) + ", " + release + " has " + std::to_string(wanted) + ")"};
  }
  WriteGate gate;
  if (*version < wanted) gate = {Verdict::NeedsUpgrade, "it was saved by an older Ghidra (database version " + std::to_string(*version) + ", " + release + " has " + std::to_string(wanted) + ")"};
  for (const LayoutFinding& f : check_layouts(db, profile, kind)) {
    if (f.level == LayoutFinding::Level::Error) return {Verdict::ReadOnly, "table " + f.table + ": " + f.message};
    if (f.older && gate.verdict == Verdict::Writable) gate = {Verdict::NeedsUpgrade, "table " + f.table + ": " + f.message};
  }
  return gate;
}

namespace {

std::optional<FieldKind> kind_of_class(std::string_view name) {
  for (const FieldKind kind : {FieldKind::Byte, FieldKind::Short, FieldKind::Int, FieldKind::Long, FieldKind::String, FieldKind::Binary,
                               FieldKind::Boolean, FieldKind::Fixed10}) {
    FieldType t;
    t.kind = kind;
    if (java_field_class(t) == name) return kind;
  }
  return std::nullopt;
}

}  // namespace

Result<Schema> schema_of(const compat::TableLayout& layout, std::vector<int>& indexed) {
  const auto type_of = [](std::string_view name) -> Result<FieldType> {
    const std::optional<FieldKind> kind = kind_of_class(name);
    if (!kind) return fail(Errc::Unsupported, "no field type for " + std::string(name));
    return FieldType::decode(static_cast<std::uint8_t>(*kind));
  };
  Schema s;
  s.version = layout.version;
  s.key_name = std::string(layout.key_name);
  auto key = type_of(layout.key_type);
  if (!key) return std::unexpected(key.error());
  s.key = *key;
  indexed.clear();
  for (std::size_t c = 0; c < layout.columns.size(); ++c) {
    const compat::ColumnLayout& column = layout.columns[c];
    auto type = type_of(column.type);
    if (!type) return std::unexpected(type.error());
    s.columns.push_back(Column{.name = std::string(column.name), .type = *type, .sparse = column.sparse});
    if (column.indexed) indexed.push_back(static_cast<int>(c));
  }
  return s;
}

std::string_view java_field_class(const FieldType& type) {
  switch (type.kind) {
    case FieldKind::Byte: return "ByteField";
    case FieldKind::Short: return "ShortField";
    case FieldKind::Int: return "IntField";
    case FieldKind::Long: return "LongField";
    case FieldKind::String: return "StringField";
    case FieldKind::Binary: return "BinaryField";
    case FieldKind::Boolean: return "BooleanField";
    case FieldKind::Fixed10: return "FixedField10";
    case FieldKind::Index: return (type.code >> 4) == 8 ? "LegacyIndexField" : "IndexField";
  }
  return "?";
}

namespace {

std::string describe(const Schema& s) {
  std::string out = std::string(java_field_class(s.key)) + " " + s.key_name + "; ";
  for (std::size_t i = 0; i < s.columns.size(); ++i) {
    if (i) out += ", ";
    out += std::string(java_field_class(s.columns[i].type)) + " " + s.columns[i].name + (s.columns[i].sparse ? " (sparse)" : "");
  }
  return out;
}

std::string describe(const compat::TableLayout& t) {
  std::string out = std::string(t.key_type) + " ?; ";
  for (std::size_t i = 0; i < t.columns.size(); ++i) {
    if (i) out += ", ";
    out += std::string(t.columns[i].type) + " " + std::string(t.columns[i].name) + (t.columns[i].sparse ? " (sparse)" : "");
  }
  return out;
}

// Program tree tables are numbered per tree ("Fragment Table0", "Module Table3" …); the
// profile lists tree 0's. A numbered name belongs to the family of its "…0" layout.
std::string_view family(std::string_view name) {
  std::size_t end = name.size();
  while (end > 0 && name[end - 1] >= '0' && name[end - 1] <= '9') --end;
  return end == name.size() ? std::string_view{} : name.substr(0, end);
}

const compat::TableLayout* find_layout(std::span<const compat::TableLayout> layouts, std::string_view name) {
  auto lookup = [&](std::string_view n) -> const compat::TableLayout* {
    auto it = std::ranges::lower_bound(layouts, n, {}, &compat::TableLayout::name);
    return it != layouts.end() && it->name == n ? &*it : nullptr;
  };
  if (const auto* l = lookup(name)) return l;
  if (const auto base = family(name); !base.empty()) return lookup(std::string(base) + "0");
  return nullptr;
}

bool same_layout(const Schema& s, const compat::TableLayout& t) {
  if (java_field_class(s.key) != t.key_type || s.columns.size() != t.columns.size()) return false;
  for (std::size_t i = 0; i < s.columns.size(); ++i) {
    const auto& a = s.columns[i];
    const auto& b = t.columns[i];
    if (a.name != b.name || java_field_class(a.type) != b.type || a.sparse != b.sparse) return false;
  }
  return true;
}

}  // namespace

std::vector<LayoutFinding> check_layouts(const Database& db, const compat::Profile& profile, DatabaseKind kind) {
  using Level = LayoutFinding::Level;
  std::vector<LayoutFinding> out;
  std::span<const compat::TableLayout> layouts;
  if (kind == DatabaseKind::Program) layouts = profile.program_layouts;
  if (kind == DatabaseKind::DataTypeArchive) layouts = profile.archive_layouts;
  if (kind == DatabaseKind::DataTypeFile) layouts = profile.file_archive_layouts;
  if (layouts.empty()) return out;
  const std::string release = "Ghidra " + std::string(profile.ghidra_version);

  for (const TableInfo& t : db.tables()) {
    if (t.is_index()) continue;
    const compat::TableLayout* it = find_layout(layouts, t.name);
    if (it == nullptr) {
      out.push_back({Level::Note, t.name, "created on demand; " + release + " lists no fixed layout"});
      continue;
    }
    if (t.schema.version > it->version) {
      out.push_back({Level::Error, t.name,
                     "schema version " + std::to_string(t.schema.version) + " is newer than " + release + "'s " +
                         std::to_string(it->version)});
    } else if (t.schema.version < it->version) {
      out.push_back({Level::Warning, t.name,
                     "schema version " + std::to_string(t.schema.version) + " predates " + release + "'s " +
                         std::to_string(it->version) + "; Ghidra upgrades it on open",
                     true});
    } else if (!same_layout(t.schema, *it)) {
      out.push_back({Level::Error, t.name,
                     "version " + std::to_string(it->version) + " layout differs: has [" + describe(t.schema) +
                         "], expected [" + describe(*it) + "]"});
    }
  }
  for (const compat::TableLayout& l : layouts) {
    if (db.find_table(l.name) != nullptr) continue;
    // A tree table family is present when any tree's table is.
    if (const auto base = family(l.name); !base.empty()) {
      const bool any_tree = std::ranges::any_of(db.tables(), [&](const TableInfo& t) {
        return !t.is_index() && family(t.name) == base;
      });
      if (any_tree) continue;
    }
    out.push_back({Level::Warning, std::string(l.name), "missing; " + release + " creates it in every new database"});
  }
  return out;
}

}  // namespace geryon::db
