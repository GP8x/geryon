#include <algorithm>
#include <cstdio>
#include <functional>
#include <set>
#include <vector>

#include "geryon/edit/editor.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "range_map.hh"
#include "records.hh"

namespace geryon::edit {

using namespace detail;
using db::Record;
using program::Address;

namespace {

constexpr std::string_view kRegisterPrefix = "Range Map - Register_", kPropertyPrefix = "Property Map - ";

}  // namespace

// What's keyed by address, in a stretch that may run across address map segments.
Result<void> Editor::clear_table(std::string_view table, const program::AddressSet& view) {
  if (writer_->find_table(table) == nullptr) return {};
  std::vector<db::Value> keys;
  if (auto r = writer_->scan(table, [&](const Record& row) {
        if (view.contains(program_->decode(row.key.integer))) keys.push_back(row.key);
        return true;
      });
      !r) {
    return r;
  }
  for (const db::Value& key : keys) {
    if (auto gone = writer_->erase(table, key); !gone) return std::unexpected(gone.error());
  }
  return {};
}

Result<void> Editor::set_data_setting(Address at, std::string_view name, std::optional<std::int64_t> value) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  return put_setting("Instance Settings", "Instance Settings Names", *key, name, value);
}

Result<void> Editor::set_data_setting_value(Address at, std::string_view name, const std::optional<std::variant<std::int64_t, std::string>>& value) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto changed = write_setting("Instance Settings", "Instance Settings Names", *key, name, value);
  if (!changed) return std::unexpected(changed.error());
  return {};
}

Result<void> Editor::set_translation(Address at, Address settings_at, const std::optional<std::string>& text) {
  // setTranslatedValue: the deprecated settings-based value cleared, then the map's.
  if (auto r = set_data_setting_value(at, "translation", std::nullopt); !r) return r;
  if (!text) {
    // It makes the map first, if there's none: its Properties row alone (createStringPropertyMap).
    auto known = writer_->get("Properties", string_value("StringTranslations"));
    if (!known) return std::unexpected(known.error());
    if (!known->has_value()) {
      Record row;
      row.key = string_value("StringTranslations");
      row.values = {byte_value(static_cast<int>(program::PropertyValue::String)), null_of(db::FieldKind::String), int_value(0)};
      if (auto r = writer_->put("Properties", row); !r) return r;
    } else if (auto gone = remove_property(at, "StringTranslations"); !gone) {
      return std::unexpected(gone.error());
    }
    return set_data_setting_value(settings_at, "translated", std::nullopt);  // TRANSLATION.clear
  }
  program::PropertyValue value;
  value.map = "StringTranslations";
  value.kind = program::PropertyValue::String;
  value.address = at;
  value.text = *text;
  if (auto r = set_property(at, value); !r) return r;
  return show_translation(settings_at, true);
}

Result<void> Editor::show_translation(Address settings_at, bool shown) {
  // TranslationSettingsDefinition's enum: SHOW_ORIGINAL 0, SHOW_TRANSLATED 1, always stored.
  return set_data_setting_value(settings_at, "translated", std::int64_t{shown ? 1 : 0});
}

Result<void> Editor::set_type_setting(std::int64_t id, std::string_view name, std::optional<std::int64_t> value) {
  return put_setting("Default Settings", "Default Settings Names", id, name, value);
}

namespace {

/// A data item in a walk of its parent's components: its type, address, and the address its
/// settings live at (an array's elements share the array's, ProgramBasedDataTypeManagerDB's
/// getDataSettingsAddress).
struct DataNode {
  std::int64_t type;
  Address at;
  Address settings;
};

/// Data.getComponent for each component: a composite's, or an array's elements.
std::vector<DataNode> data_components(const program::DataTypeManager& types, const DataNode& d) {
  std::vector<DataNode> out;
  const std::int64_t base = types.typedef_base(d.type);
  const program::DataTypeRecord* r = types.find(base);
  if (r == nullptr) return out;
  if (program::type_kind(base) == program::TypeKind::Array) {
    const int size = types.length(r->target);
    for (int i = 0; i < r->count && size > 0; ++i) {
      const Address at{d.at.space, d.at.offset + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(size)};
      out.push_back({r->target, at, d.settings});
    }
  } else if (program::type_kind(base) == program::TypeKind::Composite) {
    for (const program::TypeComponent& c : r->components) {
      const Address at{d.at.space, d.at.offset + static_cast<std::uint64_t>(c.offset)};
      out.push_back({c.type, at, at});
    }
  }
  return out;
}

/// Whether the type's getSettingsDefinitions holds EndianSettingsDefinition: integers and chars
/// (AbstractIntegerDataType's, CharDataType's), wide chars, bit-fields, and typedefs and
/// arrays of them.
bool has_endian_setting(const program::DataTypeManager& types, std::int64_t type) {
  for (int depth = 0; depth < 64; ++depth) {
    if (types.bitfield(type)) return true;
    const program::DataTypeRecord* r = types.find(type);
    if (r == nullptr) return false;
    if (r->kind == program::TypeKind::Typedef || program::type_kind(type) == program::TypeKind::Array) {
      type = r->target;
      continue;
    }
    if (r->builtin == nullptr) return false;
    const std::string_view repr = r->builtin->repr, name = r->builtin->class_name;
    return repr == "AbstractIntegerDataType" || repr == "AbstractColorDataType" || name == "WideCharDataType" ||
           name == "WideChar16DataType" || name == "WideChar32DataType";
  }
  return false;
}

}  // namespace

Result<void> Editor::set_endian(Address at, bool big) {
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->find_table("Data") != nullptr ? writer_->get("Data", long_value(*key)) : Result<std::optional<Record>>(std::nullopt);
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return fail(Errc::NotFound, "no data there");
  constexpr int kDataType = 0;  // DataDBAdapter.DATA_TYPE_ID_COL
  std::function<Result<void>(const DataNode&)> walk = [&](const DataNode& d) -> Result<void> {
    for (const DataNode& component : data_components(types(), d)) {
      if (has_endian_setting(types(), component.type)) {
        if (auto r = set_data_setting(component.settings, "endian", big ? 2 : 1); !r) return r;
      }
      for (const DataNode& inner : data_components(types(), component)) {
        if (auto r = walk(inner); !r) return r;
      }
    }
    return {};
  };
  return walk({(**row).values[kDataType].integer, at, at});
}

// SettingsDBAdapterV1: names get an index of their own, from 1.
Result<void> Editor::put_setting(std::string_view kSettings, std::string_view kNames, std::int64_t association, std::string_view name,
                                 std::optional<std::int64_t> value) {
  constexpr int kAssociation = 0, kName = 1, kLong = 2, kString = 3;
  const std::optional<std::int64_t> key = association;
  std::optional<std::int64_t> index;
  std::int64_t next = 1;
  if (auto r = writer_->scan(kNames, [&](const Record& row) {
        if (row.values[0].bytes == name) index = row.key.integer;
        next = std::max(next, row.key.integer + 1);
        return true;
      });
      !r) {
    return r;
  }
  if (!index) {
    if (!value) return {};
    Record row;
    row.key = long_value(next);
    row.values = {string_value(name)};
    if (auto r = writer_->put(kNames, row); !r) return r;
    index = next;
  }
  auto rows = writer_->keys_where(kSettings, kAssociation, long_value(*key));
  if (!rows) return std::unexpected(rows.error());
  for (const db::Value& row_key : *rows) {
    auto row = writer_->get(kSettings, row_key);
    if (!row) return std::unexpected(row.error());
    if (!row->has_value() || (**row).values[kName].integer != *index) continue;
    if (!value) {
      auto gone = writer_->erase(kSettings, row_key);
      if (!gone) return std::unexpected(gone.error());
      return {};
    }
    Record r = **row;
    r.values[kLong] = long_value(*value);
    return writer_->put(kSettings, r);
  }
  if (!value) return {};
  auto id = writer_->next_key(kSettings);
  if (!id) return std::unexpected(id.error());
  Record r;
  r.key = long_value(*id);
  db::Value short_name;
  short_name.kind = db::FieldKind::Short;
  short_name.integer = *index;
  r.values.resize(4);
  r.values[kAssociation] = long_value(*key);
  r.values[kName] = short_name;
  r.values[kLong] = long_value(*value);
  r.values[kString] = null_of(db::FieldKind::String);
  return writer_->put(kSettings, r);
}

namespace {
/// The setting's name index (SettingsDBAdapterV1's names table), made when `make` asks.
Result<std::optional<std::int64_t>> setting_name_index(db::Writer& writer, std::string_view names, std::string_view name, bool make) {
  std::optional<std::int64_t> index;
  std::int64_t next = 1;
  if (auto r = writer.scan(names, [&](const Record& row) {
        if (row.values[0].bytes == name) index = row.key.integer;
        next = std::max(next, row.key.integer + 1);
        return true;
      });
      !r) {
    return std::unexpected(r.error());
  }
  if (index || !make) return index;
  Record row;
  row.key = long_value(next);
  row.values = {string_value(name)};
  if (auto r = writer.put(names, row); !r) return std::unexpected(r.error());
  return next;
}

/// The settings record of an association and name index, if there is one.
Result<std::optional<Record>> setting_row(db::Writer& writer, std::string_view table, std::int64_t association, std::int64_t index) {
  auto rows = writer.keys_where(table, 0, long_value(association));
  if (!rows) return std::unexpected(rows.error());
  for (const db::Value& key : *rows) {
    auto row = writer.get(table, key);
    if (!row) return std::unexpected(row.error());
    if (row->has_value() && (**row).values[1].integer == index) return **row;
  }
  return std::nullopt;
}
}  // namespace

Result<bool> Editor::update_setting(std::string_view table, std::string_view names, std::int64_t association, std::string_view name,
                                    std::optional<std::string> text, std::int64_t number) {
  // A blank string is none, the rest trimmed.
  if (text) {
    const std::size_t first = text->find_first_not_of(" \t\n\r\f\v");
    if (first == std::string::npos) {
      text.reset();
    } else {
      *text = text->substr(first, text->find_last_not_of(" \t\n\r\f\v") - first + 1);
    }
  }
  auto index = setting_name_index(*writer_, names, name, true);
  if (!index) return std::unexpected(index.error());
  auto row = setting_row(*writer_, table, association, **index);
  if (!row) return std::unexpected(row.error());
  Record r;
  if (*row) {
    r = **row;
    const bool same_text = r.values[3].null ? !text : text && r.values[3].bytes == *text;
    if (r.values[2].integer == number && same_text) return false;
  } else {
    auto key = writer_->next_key(table);
    if (!key) return std::unexpected(key.error());
    r.key = long_value(*key);
    db::Value short_name;
    short_name.kind = db::FieldKind::Short;
    short_name.integer = **index;
    r.values.resize(4);
    r.values[0] = long_value(association);
    r.values[1] = short_name;
  }
  r.values[2] = long_value(number);
  r.values[3] = text ? string_value(*text) : null_of(db::FieldKind::String);
  if (auto w = writer_->put(table, r); !w) return std::unexpected(w.error());
  return true;
}

Result<bool> Editor::clear_setting(std::string_view table, std::string_view names, std::int64_t association, std::string_view name) {
  if (writer_->find_table(names) == nullptr) return false;
  auto index = setting_name_index(*writer_, names, name, false);
  if (!index) return std::unexpected(index.error());
  if (!*index) return false;
  auto row = setting_row(*writer_, table, association, **index);
  if (!row) return std::unexpected(row.error());
  if (!*row) return false;
  if (auto gone = writer_->erase(table, (**row).key); !gone) return std::unexpected(gone.error());
  return true;
}

std::vector<std::string> Editor::typedef_setting_names(std::int64_t typedef_id) {
  // TypedefDB.getTypeDefSettingsDefinitions: its base's, through typedefs and arrays to a pointer
  // (PointerDataType's five, in their order), else none.
  std::int64_t at = typedef_id;
  for (int depth = 0; depth < 64; ++depth) {
    const program::TypeKind kind = program::type_kind(at);
    if (kind == program::TypeKind::Pointer && depth > 0) return {"ptr_type", "addr_space_name", "offset_mask", "offset_shift", "component_offset"};
    if (kind != program::TypeKind::Typedef && kind != program::TypeKind::Array) return {};
    auto row = writer_->get(kind == program::TypeKind::Typedef ? "Typedefs" : "Arrays", long_value(at));
    if (!row || !*row) return {};
    at = (**row).values[0].integer;
  }
  return {};
}

Result<void> Editor::update_auto_name(std::int64_t typedef_id) {
  // generateTypedefName: its base's name, then each typedef setting's attribute.
  constexpr std::string_view kSettings = "Default Settings", kNames = "Default Settings Names";
  auto row = writer_->get("Typedefs", long_value(typedef_id));
  if (!row) return std::unexpected(row.error());
  if (!*row || ((**row).values[1].integer & 1) == 0) return {};
  Record r = **row;
  auto base = stored_type_name(r.values[0].integer);
  if (!base) return std::unexpected(base.error());
  const auto value = [&](std::string_view name) -> Result<std::optional<Record>> {
    if (writer_->find_table(kNames) == nullptr) return std::nullopt;
    auto index = setting_name_index(*writer_, kNames, name, false);
    if (!index) return std::unexpected(index.error());
    if (!*index) return std::nullopt;
    return setting_row(*writer_, kSettings, typedef_id, **index);
  };
  const auto hex = [](std::uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
    return std::string(buf);
  };
  std::string attributes;
  const auto add = [&](const std::string& a) { attributes += (attributes.empty() ? "" : ",") + a; };
  for (const std::string& name : typedef_setting_names(typedef_id)) {
    auto v = value(name);
    if (!v) return std::unexpected(v.error());
    if (!*v) continue;
    const std::int64_t n = (**v).values[2].integer;
    if (name == "ptr_type") {
      static constexpr std::string_view kChoices[] = {"default", "image-base-relative", "relative", "file-offset"};
      if (n > 0 && n < 4) add(std::string(kChoices[n]));
    } else if (name == "addr_space_name") {
      if (!(**v).values[3].null && (**v).values[3].bytes.find_first_not_of(" \t\n\r\f\v") != std::string::npos) add("space(" + (**v).values[3].bytes + ")");
    } else if (name == "offset_mask") {
      if (n != -1) add("mask(0x" + hex(static_cast<std::uint64_t>(n)) + ")");
    } else if (name == "offset_shift") {
      if (n != 0) add("shift(" + std::to_string(n) + ")");
    } else if (name == "component_offset") {
      if (n != 0) add("offset(" + std::string(n < 0 ? "-" : "") + "0x" + hex(n < 0 ? 0 - static_cast<std::uint64_t>(n) : static_cast<std::uint64_t>(n)) + ")");
    }
  }
  const std::string name = *base + " __((" + attributes + "))";
  if (r.values[2].bytes == name) return {};
  r.values[2] = string_value(name);
  if (auto w = writer_->put("Typedefs", r); !w) return w;
  type_index_.reset();
  return index_types();
}

Result<void> Editor::set_color(const program::AddressSet& view, std::optional<std::int32_t> rgba) {
  detail::RangeMap map(*writer_, *program_, "IntMap - LISTING_COLOR", db::FieldKind::Int, true, [this](Address a) { return address_key(a); });
  std::optional<db::Value> value;
  if (rgba) value = int_value(*rgba);
  for (const auto& range : view.ranges()) {
    if (auto r = map.paint(range.first, range.last, value); !r) return r;
  }
  return {};
}

namespace {

// DBPropertyMapManager's types, and what each holds in its map.
Result<db::FieldKind> field_of(program::PropertyValue::Kind kind) {
  switch (kind) {
    case program::PropertyValue::Int: return db::FieldKind::Int;
    case program::PropertyValue::Long: return db::FieldKind::Long;
    case program::PropertyValue::String: return db::FieldKind::String;
    default: return fail(Errc::Unsupported, "that kind of property isn't written");
  }
}

}  // namespace

Result<std::optional<program::PropertyValue>> Editor::property(Address at, std::string_view map) {
  auto known = writer_->get("Properties", string_value(map));
  if (!known) return std::unexpected(known.error());
  if (!known->has_value()) return std::nullopt;
  const std::string table = std::string(kPropertyPrefix) + std::string(map);
  if (writer_->find_table(table) == nullptr) return std::nullopt;
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  auto row = writer_->get(table, long_value(*key));
  if (!row) return std::unexpected(row.error());
  if (!row->has_value()) return std::nullopt;
  program::PropertyValue out;
  out.map = std::string(map);
  out.address = at;
  out.kind = static_cast<program::PropertyValue::Kind>(static_cast<int>((**known).values[0].integer));
  const db::Record& r = **row;
  if (!r.values.empty()) {
    if (out.kind == program::PropertyValue::String) out.text = r.values[0].bytes;
    if (out.kind == program::PropertyValue::Int || out.kind == program::PropertyValue::Long) out.number = r.values[0].integer;
  }
  return out;
}

Result<void> Editor::set_property(Address at, const program::PropertyValue& value) {
  constexpr std::string_view kProperties = "Properties";
  const std::string table = std::string(kPropertyPrefix) + value.map;
  const db::Value name = string_value(value.map);
  auto known = writer_->get(kProperties, name);
  if (!known) return std::unexpected(known.error());
  if (known->has_value() && static_cast<int>((**known).values[0].integer) != static_cast<int>(value.kind)) {
    return fail(Errc::InvalidArgument, "property map " + value.map + " holds something else");
  }
  // DBPropertyMapManager writes the map's Properties row when the map is made, and PropertyMapDB
  // makes its table at the first add: a map Ghidra made but never filled has the row alone.
  if (writer_->find_table(table) == nullptr) {
    db::Schema s;
    s.version = 0;
    s.key_name = "Address";
    if (value.kind != program::PropertyValue::Void) {
      auto field = field_of(value.kind);
      if (!field) return std::unexpected(field.error());
      db::Column c;
      c.name = "Value";
      c.type.kind = *field;
      c.type.code = static_cast<std::uint8_t>(*field);
      s.columns.push_back(std::move(c));
    }
    if (auto r = writer_->create_table(table, std::move(s)); !r) return r;
  }
  if (!known->has_value()) {
    Record row;
    row.key = name;
    row.values = {byte_value(static_cast<int>(value.kind)), null_of(db::FieldKind::String), int_value(0)};
    if (auto r = writer_->put(kProperties, row); !r) return r;
  }
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  Record r;
  r.key = long_value(*key);
  switch (value.kind) {
    case program::PropertyValue::Int: r.values = {int_value(static_cast<int>(value.number))}; break;
    case program::PropertyValue::Long: r.values = {long_value(value.number)}; break;
    case program::PropertyValue::String: r.values = {string_value(value.text)}; break;
    default: break;
  }
  return writer_->put(table, r);
}

// DBPropertyMapManager.removePropertyMap: the map's table and its Properties row; false for a
// map that isn't there.
Result<bool> Editor::remove_property_map(std::string_view map) {
  auto known = writer_->get("Properties", string_value(map));
  if (!known) return std::unexpected(known.error());
  if (!known->has_value()) return false;
  const std::string table = std::string(kPropertyPrefix) + std::string(map);
  if (writer_->find_table(table) != nullptr) {
    if (auto r = writer_->delete_table(table); !r) return std::unexpected(r.error());
  }
  auto gone = writer_->erase("Properties", string_value(map));
  if (!gone) return std::unexpected(gone.error());
  return true;
}

// PropertyMapDB.removeRange.
Result<void> Editor::remove_property_range(std::string_view map, Address first, Address last) {
  const std::string table = std::string(kPropertyPrefix) + std::string(map);
  if (writer_->find_table(table) == nullptr) return {};
  program::AddressSet range;
  range.add(first, last);
  return clear_table(table, range);
}

Result<bool> Editor::remove_property(Address at, std::string_view map) {
  const std::string table = std::string(kPropertyPrefix) + std::string(map);
  if (writer_->find_table(table) == nullptr) return false;
  auto key = address_key(at);
  if (!key) return std::unexpected(key.error());
  return writer_->erase(table, long_value(*key));
}

Result<void> Editor::clear(const program::AddressSet& view, const ClearOptions& options, listing::ListingModel& model) {
  if (options.equates) {
    if (auto r = clear_equates(view); !r) return r;
  }
  if (options.instructions || options.data) {
    for (const auto& range : view.ranges()) {
      if (options.instructions && options.data) {
        if (auto r = clear_code_units(range.first, range.last, options.registers, model); !r) return r;
        continue;
      }
      // getInstructionRanges and getDataRanges: one kind alone, whole code units at a time.
      for (const listing::ListingModel::DefinedUnit& unit : model.defined_units(range.first, range.last)) {
        if (unit.instruction != options.instructions) continue;
        if (auto r = clear_code_units(unit.first, unit.last, options.registers, model); !r) return r;
      }
    }
  }
  if (options.comments) {
    // Listing.clearComments: each leaves its history, PRE, POST, EOL, PLATE and REPEATABLE in turn.
    std::vector<Record> rows;
    if (auto r = writer_->scan("Comments", [&](const Record& row) {
          if (view.contains(program_->decode(row.key.integer))) rows.push_back(row);
          return true;
        });
        !r) {
      return r;
    }
    for (const Record& row : rows) {
      for (const CommentKind kind : {CommentKind::Pre, CommentKind::Post, CommentKind::Eol, CommentKind::Plate, CommentKind::Repeatable}) {
        if (row.values[static_cast<std::size_t>(kind)].null) continue;
        if (auto r = set_comment(program_->decode(row.key.integer), kind, std::nullopt); !r) return r;
      }
    }
  }
  std::set<Address> entries;
  if (options.functions) {
    // getFunctions: those that start here.
    for (const program::Function& f : model.functions().all()) {
      if (!f.external && view.contains(f.entry)) entries.insert(f.entry);
    }
    for (const Address& entry : entries) {
      if (auto r = remove_function(entry); !r) return std::unexpected(r.error());
    }
  }
  if (options.symbols) {
    // A function's symbol can have just become a label.
    std::set<Address> at = entries;
    for (const program::Symbol& s : model.symbols().all()) {
      if (s.address.valid() && view.contains(s.address)) at.insert(s.address);
    }
    for (const Address& a : at) {
      auto key = address_key(a);
      if (!key) return std::unexpected(key.error());
      auto here = symbols_at(*key);
      if (!here) return std::unexpected(here.error());
      for (const Record& r : *here) {
        if (r.values[kType].integer != label_type_ || (r.values[kFlags].integer & kPinnedFlag) != 0) continue;
        if (auto gone = remove_symbol(r.key.integer); !gone) return std::unexpected(gone.error());
      }
    }
  }
  if (options.properties) {
    std::vector<std::string> names;
    if (writer_->find_table("Properties") != nullptr) {
      if (auto r = writer_->scan("Properties", [&](const Record& row) {
            names.push_back(row.key.bytes);
            return true;
          });
          !r) {
        return r;
      }
    }
    for (const std::string& name : names) {
      if (auto r = clear_table(std::string(kPropertyPrefix) + name, view); !r) return r;
    }
  }
  if (options.registers) {
    const program::Register* context = model.instruction_reader().context_register();
    std::vector<std::string> names;
    for (const db::TableInfo& t : writer_->tables()) {
      if (t.is_index() || !t.name.starts_with(kRegisterPrefix)) continue;
      std::string name = t.name.substr(kRegisterPrefix.size());
      if (context == nullptr || name != context->name) names.push_back(std::move(name));
    }
    for (const std::string& name : names) {
      detail::RangeMap map(*writer_, *program_, "Register_" + name, db::FieldKind::Binary, false, [this](Address a) { return address_key(a); });
      for (const auto& range : view.ranges()) {
        if (auto r = map.paint(range.first, range.last, std::nullopt); !r) return r;
      }
    }
  }
  if (options.bookmarks) {
    for (const auto& range : view.ranges()) {
      for (const listing::ListingModel::Mark& mark : model.marks(range.first, range.last)) {
        if (auto gone = remove_bookmark(mark.address, mark.type, mark.category); !gone) return std::unexpected(gone.error());
      }
    }
  }
  if (options.instructions && options.data) return {};
  std::set<int> sources;
  if (options.user_references) sources.insert(user_source_);
  if (options.default_references) sources.insert(default_source_);
  if (options.import_references) sources.insert(imported_source_);
  if (options.analysis_references) sources.insert(analysis_source_);
  if (sources.empty()) return {};
  for (const auto& [from, refs] : model.references().from()) {
    if (!view.contains(from)) continue;
    if (auto r = remove_references_from(from, sources); !r) return r;
  }
  return {};
}

}  // namespace geryon::edit
