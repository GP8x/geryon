#include "geryon/db/db_settings.hh"

#include "geryon/base/paths.hh"

namespace geryon::db {

Result<void> register_settings(settings::Registry& registry) {
  using settings::Spec;
  using settings::Type;
  {
    Spec s;
    s.key = std::string(keys::unpack_dir.name);
    s.type = Type::Path;
    s.default_value = std::string();
    s.category = "Database";
    s.doc = "Where packed databases (.gdt, .gzf) are unpacked while open, as unnamed files that "
            "vanish when closed. Empty means the tmp directory in Geryon's cache directory.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::max_unpacked_size.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{65536};
    s.min = 1;
    s.category = "Database";
    s.doc = "Largest content, in MiB, Geryon unpacks from a packed database; a guard against "
            "decompression bombs in untrusted archives.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    s.security = true;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::max_undos.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{50};
    s.min = 0;
    s.category = "Database";
    s.doc = "How many steps of undo each open program keeps. Unlike Ghidra, a Save doesn't clear them.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::backups_kept.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{1};
    s.min = 0;
    s.category = "Database";
    s.doc = "How many previous versions of each program a Save keeps in the project's .geryon folder. "
            "0 deletes the previous version, as Ghidra does.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::changed_buffers_dir.name);
    s.type = Type::Path;
    s.default_value = std::string();
    s.category = "Database";
    s.doc = "Where unsaved changes to databases are kept, in unnamed files that vanish when closed. Use a "
            "disk: in a RAM-backed directory they stay in memory. Empty means the tmp directory in "
            "Geryon's cache directory.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::recovery_minutes.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{5};
    s.min = 0;
    s.category = "Database";
    s.doc = "Minutes between recovery snapshots of unsaved programs; 0 turns them off. They're Ghidra's own "
            "files, so either tool can recover after a crash.";
    s.scopes = settings::kSystemAndUser;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

StoreOptions store_options(const settings::Store& store) {
  StoreOptions o;
  o.spill_dir = paths::expand_user(store.get(keys::changed_buffers_dir));
  o.max_undos = static_cast<int>(store.get(keys::max_undos));
  return o;
}

UnpackOptions unpack_options(const settings::Store& store) {
  UnpackOptions o;
  o.scratch_dir = paths::expand_user(store.get(keys::unpack_dir));
  o.max_size = static_cast<std::uint64_t>(store.get(keys::max_unpacked_size)) << 20;
  return o;
}

}  // namespace geryon::db
