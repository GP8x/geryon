#include "geryon/edit/create.hh"

#include <algorithm>
#include <chrono>
#include <map>
#include <ranges>
#include <span>

#include "geryon/db/layout.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/writer.hh"
#include "geryon/edit/editor.hh"
#include "records.hh"
#include "type_resolve.hh"

namespace geryon::edit {

namespace {

using namespace detail;

const compat::TableLayout* layout_of(std::span<const compat::TableLayout> layouts, std::string_view name) {
  const auto found = std::ranges::lower_bound(layouts, name, {}, &compat::TableLayout::name);
  return found != layouts.end() && found->name == name ? &*found : nullptr;
}

/// A new database's tables, each with its indexes, in the order Ghidra makes them.
Result<void> create_tables(db::Writer& writer, std::span<const compat::NewTable> tables, std::span<const compat::TableLayout> layouts) {
  for (std::size_t i = 0; i < tables.size(); ++i) {
    if (!tables[i].indexed_column.empty()) continue;
    const compat::TableLayout* layout = layout_of(layouts, tables[i].name);
    if (layout == nullptr) return fail(Errc::Unsupported, "the profile has no layout for " + std::string(tables[i].name));
    std::vector<int> any_order;
    auto schema = db::schema_of(*layout, any_order);
    if (!schema) return std::unexpected(schema.error());
    std::vector<int> indexes;
    for (std::size_t j = i + 1; j < tables.size() && tables[j].name == tables[i].name && !tables[j].indexed_column.empty(); ++j) {
      const auto column = std::ranges::find(schema->columns, tables[j].indexed_column, &db::Column::name);
      if (column == schema->columns.end()) return fail(Errc::Unsupported, std::string(tables[i].name) + " has no column to index");
      indexes.push_back(static_cast<int>(column - schema->columns.begin()));
    }
    if (auto r = writer.create_table(tables[i].name, std::move(*schema), indexes); !r) return r;
  }
  return {};
}

Result<void> put_string(db::Writer& writer, std::string_view table, std::string_view key, std::string_view value) {
  db::Record r;
  r.key = string_value(key);
  r.values.push_back(string_value(value));
  return writer.put(table, r);
}

Result<int> option_type(const compat::Profile& profile, std::string_view name) {
  const auto type = compat::Profile::lookup(profile.option_types, name);
  if (!type) return fail(Errc::Unsupported, "the profile has no option type " + std::string(name));
  return *type;
}

}  // namespace

Result<std::shared_ptr<db::Store>> create_program_database(const ProgramIdentity& identity, const compat::Profile& profile,
                                                           std::int64_t now) {
  const auto organization =
      compat::Profile::lookup(profile.compiler_organizations, identity.language_id + "/" + identity.compiler_spec_id);
  if (!organization || *organization < 0 || static_cast<std::size_t>(*organization) >= profile.organizations.size()) {
    return fail(Errc::Unsupported, "Ghidra " + std::string(profile.ghidra_version) + " has no data organization for " +
                                       identity.language_id + " with " + identity.compiler_spec_id);
  }
  const auto string_type = option_type(profile, "STRING_TYPE");
  if (!string_type) return std::unexpected(string_type.error());
  const auto date_type = option_type(profile, "DATE_TYPE");
  if (!date_type) return std::unexpected(date_type.error());

  auto writer = db::Writer::create();
  if (!writer) return std::unexpected(writer.error());
  db::Writer& w = **writer;
  if (auto r = w.begin(); !r) return std::unexpected(r.error());
  auto made = [&]() -> Result<void> {
    if (auto r = create_tables(w, profile.new_program_tables, profile.program_layouts); !r) return r;
    // ProgramDB.createProgramInfo, keeping the old language name record as Java does.
    for (const auto& [key, value] : {std::pair<std::string_view, std::string_view>{"Program Name", identity.name},
                                     {"Language Name", identity.language_id},
                                     {"Language ID", identity.language_id},
                                     {"Compiler Spec ID", identity.compiler_spec_id},
                                     {"Language Version", identity.language_version}}) {
      if (auto r = put_string(w, "Program", key, value); !r) return r;
    }
    if (auto r = put_string(w, "Program", "DB Version", std::to_string(profile.program_db_version)); !r) return r;

    // The data type manager's version, and its data organization as DataOrganizationImpl.save
    // writes it.
    if (auto r = put_string(w, "DataTypeManager", "DB Version", std::to_string(profile.data_type_manager_db_version)); !r) return r;
    if (auto r = put_string(w, "DataTypeManager", "GHIDRA Version", profile.ghidra_version); !r) return r;
    for (const compat::NameEntry& e : profile.organizations[*organization].stored) {
      if (auto r = put_string(w, "DataTypeManager", e.name, e.value); !r) return r;
    }

    // SourceArchiveAdapterV0: the program's own archive, synced as it's made.
    db::Record local;
    local.key = long_value(0);
    local.values = {null_of(FieldKind::String), null_of(FieldKind::String), byte_value(0), long_value(now), boolean_value(false)};
    if (auto r = w.put("Data Type Archive IDs", local); !r) return r;

    // TreeManager: the default tree, whose root module takes the program's name.
    db::Record tree;
    tree.key = long_value(0);
    tree.values = {string_value("Program Tree"), long_value(0)};
    if (auto r = w.put("Trees", tree); !r) return r;
    db::Record root;
    root.key = long_value(0);
    root.values = {string_value(identity.name), null_of(FieldKind::String), int_value(0)};
    if (auto r = w.put("Module Table0", root); !r) return r;

    // ProgramDB.createProgramInformationOptions: the location and format it sets are the
    // registered defaults, which options don't store.
    for (const auto& [name, value, type] : {std::tuple<std::string_view, std::string, int>{"Created With Ghidra Version", std::string(profile.ghidra_version), *string_type},
                                            {"Date Created", std::to_string(now), *date_type}}) {
      db::Record option;
      option.key = string_value("Program Information." + std::string(name));
      option.values = {string_value(value), byte_value(type)};
      if (auto r = w.put("Property Table", option); !r) return r;
    }
    return {};
  }();
  if (!made) {
    w.abort();
    return std::unexpected(made.error());
  }
  if (auto r = w.commit("Create program"); !r) return std::unexpected(r.error());
  return w.shared_store();
}

namespace {

/// What FileDataTypeManager.createFileArchive and new DataTypeArchiveDB make: the release's tables
/// in its order, the archive's own source archive record and its DataTypeManager records; a
/// project archive's version and information options too.
Result<std::shared_ptr<db::Store>> create_archive_database(const std::optional<ArchiveArchitecture>& architecture, const compat::Profile& profile,
                                                           std::int64_t now, bool project, std::optional<std::size_t> given = std::nullopt) {
  const std::span<const compat::NewTable> tables = project ? profile.new_project_archive_tables : profile.new_file_archive_tables;
  if (tables.empty()) {
    return fail(Errc::Unsupported, "Ghidra " + std::string(profile.ghidra_version) + "'s profile doesn't say what a new archive holds");
  }
  std::optional<std::size_t> organization;
  if (architecture) {
    const auto found = compat::Profile::lookup(profile.compiler_organizations, architecture->language_id + "/" + architecture->compiler_spec_id);
    if (!found || *found < 0 || static_cast<std::size_t>(*found) >= profile.organizations.size()) {
      return fail(Errc::Unsupported, "Ghidra " + std::string(profile.ghidra_version) + " has no data organization for " + architecture->language_id + " with " +
                                         architecture->compiler_spec_id);
    }
    organization = static_cast<std::size_t>(*found);
  } else if (given) {
    if (*given >= profile.organizations.size()) return fail(Errc::InvalidArgument, "no data organization " + std::to_string(*given));
    organization = *given;
  } else {
    organization = profile.default_organization();
    if (!organization) return fail(Errc::Unsupported, "no default data organization in the profile");
  }
  std::optional<int> string_type, date_type;
  if (project) {
    auto s = option_type(profile, "STRING_TYPE");
    if (!s) return std::unexpected(s.error());
    auto d = option_type(profile, "DATE_TYPE");
    if (!d) return std::unexpected(d.error());
    string_type = *s;
    date_type = *d;
  }

  auto writer = db::Writer::create();
  if (!writer) return std::unexpected(writer.error());
  db::Writer& w = **writer;
  if (auto r = w.begin(); !r) return std::unexpected(r.error());
  auto made = [&]() -> Result<void> {
    if (auto r = create_tables(w, tables, project ? profile.archive_layouts : profile.file_archive_layouts); !r) return r;
    if (architecture) {
      // StandAloneDataTypeManager.setProgramArchitecture: a VariableStorageManagerDB, its table as
      // a program's, after the rest.
      static constexpr compat::NewTable kStorage[] = {{"Variable Storage", ""}, {"Variable Storage", "Hash"}};
      if (auto r = create_tables(w, kStorage, profile.program_layouts); !r) return r;
    }
    if (project) {
      // DataTypeArchiveDB.createDatabase: its own version.
      if (auto r = put_string(w, "Data Type Archive", "DB Version", std::to_string(profile.data_type_archive_db_version)); !r) return r;
    }
    // SourceArchiveAdapterV0: the archive's own, synced as it's made.
    db::Record local;
    local.key = long_value(0);
    local.values = {null_of(FieldKind::String), null_of(FieldKind::String), byte_value(0), long_value(now), boolean_value(false)};
    if (auto r = w.put("Data Type Archive IDs", local); !r) return r;
    // DataTypeManagerDB's version, then StandAloneDataTypeManager's architecture (the language's
    // major version alone), then DataOrganizationImpl.save.
    if (auto r = put_string(w, "DataTypeManager", "DB Version", std::to_string(profile.data_type_manager_db_version)); !r) return r;
    if (auto r = put_string(w, "DataTypeManager", "GHIDRA Version", profile.ghidra_version); !r) return r;
    if (architecture) {
      const std::string major = architecture->language_version.substr(0, architecture->language_version.find('.'));
      for (const auto& [key, value] : {std::pair<std::string_view, std::string_view>{"Language ID", architecture->language_id},
                                       {"Compiler Spec ID", architecture->compiler_spec_id},
                                       {"Language Version", major}}) {
        if (auto r = put_string(w, "DataTypeManager", key, value); !r) return r;
      }
    }
    for (const compat::NameEntry& e : profile.organizations[*organization].stored) {
      if (auto r = put_string(w, "DataTypeManager", e.name, e.value); !r) return r;
    }
    if (project) {
      // DataTypeArchiveDB.propertiesCreate.
      for (const auto& [name, value, type] : {std::tuple<std::string_view, std::string, int>{"Created With Ghidra Version", std::string(profile.ghidra_version), *string_type},
                                              {"Date Created", std::to_string(now), *date_type}}) {
        db::Record option;
        option.key = string_value("Data Type Archive Information." + std::string(name));
        option.values = {string_value(value), byte_value(type)};
        if (auto r = w.put("Property Table", option); !r) return r;
      }
    }
    return {};
  }();
  if (!made) {
    w.abort();
    return std::unexpected(made.error());
  }
  if (auto r = w.commit("Create archive"); !r) return std::unexpected(r.error());
  return w.shared_store();
}

}  // namespace

Result<std::shared_ptr<db::Store>> create_file_archive_database(const std::optional<ArchiveArchitecture>& architecture, const compat::Profile& profile,
                                                                std::int64_t now) {
  return create_archive_database(architecture, profile, now, false);
}

Result<std::shared_ptr<db::Store>> create_file_archive_database(std::size_t organization, const compat::Profile& profile, std::int64_t now) {
  return create_archive_database(std::nullopt, profile, now, false, organization);
}

Result<void> make_project_archive(db::Writer& writer, const compat::Profile& profile) {
  // DataTypeManagerDB in UPGRADE mode: Geryon takes this release's alone.
  auto version = writer.get("DataTypeManager", string_value("DB Version"));
  if (!version) return std::unexpected(version.error());
  const std::string stored = *version ? (**version).values.at(0).bytes : std::string("1");
  if (stored != std::to_string(profile.data_type_manager_db_version)) {
    return fail(Errc::Unsupported, "its data types are version " + stored + ", Ghidra " + std::string(profile.ghidra_version) + "'s " +
                                       std::to_string(profile.data_type_manager_db_version) + ": open it in Ghidra " + std::string(profile.ghidra_version) +
                                       " and save it there first");
  }
  // DataTypeManagerDB's UPGRADE open writes its data map's versions: this Ghidra's among them.
  if (auto r = put_string(writer, "DataTypeManager", "DB Version", std::to_string(profile.data_type_manager_db_version)); !r) return r;
  if (auto r = put_string(writer, "DataTypeManager", "GHIDRA Version", profile.ghidra_version); !r) return r;
  // initializeDatabase's createDatabase, then upgradeDatabase.
  if (writer.find_table("Data Type Archive") == nullptr) {
    static constexpr compat::NewTable kTable[] = {{"Data Type Archive", ""}};
    if (auto r = create_tables(writer, kTable, profile.archive_layouts); !r) return r;
  }
  return put_string(writer, "Data Type Archive", "DB Version", std::to_string(profile.data_type_archive_db_version));
}

Result<std::shared_ptr<db::Store>> create_project_archive_database(const std::optional<ArchiveArchitecture>& architecture, const compat::Profile& profile,
                                                                   std::int64_t now) {
  return create_archive_database(architecture, profile, now, true);
}

Result<void> Editor::set_archive_architecture(const std::optional<ArchiveArchitecture>& architecture, bool clear) {
  if (!is_archive()) return fail(Errc::Unsupported, "a program's architecture is its language's");
  constexpr std::string_view kMap = "DataTypeManager", kStorage = "Variable Storage";
  constexpr std::string_view kLanguage = "Language ID", kCompiler = "Compiler Spec ID", kVersion = "Language Version";
  std::map<std::string, std::string> map;
  if (auto r = writer_->scan(kMap, [&](const db::Record& rec) {
        map[rec.key.bytes] = rec.values.at(0).bytes;
        return true;
      });
      !r) {
    return r;
  }
  const bool had = map.contains(std::string(kLanguage)) || map.contains(std::string(kCompiler));
  if (!architecture && !had) return {};  // nothing to clear
  const compat::Profile& profile = *profile_;
  std::optional<std::size_t> organization;
  if (architecture) {
    const auto found = compat::Profile::lookup(profile.compiler_organizations, architecture->language_id + "/" + architecture->compiler_spec_id);
    if (!found || *found < 0 || static_cast<std::size_t>(*found) >= profile.organizations.size()) {
      return fail(Errc::Unsupported, "Ghidra " + std::string(profile.ghidra_version) + " has no data organization for " + architecture->language_id + " with " +
                                         architecture->compiler_spec_id);
    }
    organization = static_cast<std::size_t>(*found);
  } else {
    organization = profile.default_organization();
    if (!organization) return fail(Errc::Unsupported, "no default data organization in the profile");
  }
  // CLEAR: deleteAllProgramArchitectureData first.
  if (architecture && had && clear) {
    for (const std::string_view key : {kLanguage, kVersion, kCompiler}) {
      if (auto r = writer_->erase(kMap, string_value(key)); !r) return std::unexpected(r.error());
    }
    if (writer_->find_table(kStorage) != nullptr) {
      if (auto r = writer_->delete_table(kStorage); !r) return r;
    }
  }
  // Variable storage isn't translated (ProgramArchitectureTranslator): an archive with some keeps
  // its language.
  const bool storage = writer_->find_table(kStorage) != nullptr;
  if (architecture && had && !clear && storage && map[std::string(kLanguage)] != architecture->language_id) {
    bool any = false;
    if (auto r = writer_->scan(kStorage, [&](const db::Record&) {
          any = true;
          return false;
        });
        !r) {
      return r;
    }
    if (any) return fail(Errc::Unsupported, "the archive has variable storage, which Geryon doesn't translate to another language yet");
  }
  if (architecture) {
    // createProgramArchitectureData: the ids, the language's major version, then a
    // VariableStorageManagerDB where there isn't one.
    const std::string major = architecture->language_version.substr(0, architecture->language_version.find('.'));
    for (const auto& [key, value] : {std::pair<std::string_view, std::string_view>{kLanguage, architecture->language_id},
                                     {kCompiler, architecture->compiler_spec_id},
                                     {kVersion, major}}) {
      if (auto r = put_string(*writer_, kMap, key, value); !r) return r;
    }
    if (!storage) {
      static constexpr compat::NewTable kStorageTables[] = {{"Variable Storage", ""}, {"Variable Storage", "Hash"}};
      if (auto r = create_tables(*writer_, kStorageTables, profile.program_layouts); !r) return r;
    }
  } else {
    // deleteAllProgramArchitectureData.
    for (const std::string_view key : {kLanguage, kVersion, kCompiler}) {
      if (auto r = writer_->erase(kMap, string_value(key)); !r) return std::unexpected(r.error());
    }
    if (storage) {
      if (auto r = writer_->delete_table(kStorage); !r) return r;
    }
  }
  if (auto r = store_organization(*organization, architecture ? std::optional(std::pair{architecture->language_id, architecture->compiler_spec_id}) : std::nullopt); !r) return r;
  return touch_own_archive();
}

Result<void> Editor::store_organization(std::size_t organization, const std::optional<std::pair<std::string, std::string>>& architecture) {
  constexpr std::string_view kMap = "DataTypeManager", kOrg = "dataOrg.";
  const compat::Profile& profile = *profile_;
  // hasDataOrganizationChange(false): what's stored (none counts as a change) against the new one.
  std::vector<std::pair<std::string, std::string>> stored, wanted;
  if (auto r = writer_->scan(kMap, [&](const db::Record& rec) {
        if (rec.key.bytes.starts_with(kOrg)) stored.emplace_back(rec.key.bytes, rec.values.at(0).bytes);
        return true;
      });
      !r) {
    return r;
  }
  for (const compat::NameEntry& e : profile.organizations[organization].stored) wanted.emplace_back(std::string(e.name), std::string(e.value));
  std::ranges::sort(stored);
  std::ranges::sort(wanted);
  const bool org_changed = stored.empty() || stored != wanted;
  // compilerSpecChanged: saveDataOrganization, then the composites where it changed.
  for (const auto& [k, v] : stored) {
    if (auto r = writer_->erase(kMap, string_value(k)); !r) return std::unexpected(r.error());
  }
  for (const compat::NameEntry& e : profile.organizations[organization].stored) {
    if (auto r = put_string(*writer_, kMap, e.name, e.value); !r) return r;
  }
  // What's read of the types from here on is under the new organization (it's stored once the step is).
  forget_types();
  types();
  if (types_) types_->set_organization(organization, architecture);
  if (org_changed) {
    detail::Resolver resolver(*this);
    auto fixed = resolver.fixup_composites();
    resolver.cut_views();
    if (!fixed) return fixed;
  }
  return {};
}

Result<void> Editor::touch_own_archive() {
  // updateLastChangeTime: the manager's own source archive record synced now.
  auto own = writer_->get("Data Type Archive IDs", long_value(0));
  if (!own) return std::unexpected(own.error());
  if (*own) {
    db::Record r = **own;
    r.values[3] = long_value(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    if (auto w = writer_->put("Data Type Archive IDs", r); !w) return w;
  }
  return {};
}

Result<void> save_file_archive(db::Writer& writer, const std::filesystem::path& file) {
  // PackedDatabase.packDatabase: the buffer file written whole, then packed beside the archive.
  const std::filesystem::path buffers = file.string() + ".geryon-gbf";
  std::error_code ec;
  std::filesystem::remove(buffers, ec);
  auto r = writer.save_copy(buffers);
  if (r) r = db::write_packed(buffers, file, {.item_name = "Archive", .content_type = "Archive", .file_type = 0});
  std::filesystem::remove(buffers, ec);
  return r;
}

}  // namespace geryon::edit
