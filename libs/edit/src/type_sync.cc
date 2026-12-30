// Sync with a source archive: Ghidra 12.2's DataTypeSynchronizer and DataTypeSyncInfo, and
// DataTypeManagerDB's associateDataTypeWithArchive and disassociate.

#include <algorithm>
#include <chrono>
#include <map>
#include <set>

#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "records.hh"
#include "type_resolve.hh"

namespace geryon::edit {

using namespace detail;
using db::FieldKind;
using db::Record;

namespace {

constexpr std::int64_t kLocalArchive = 0, kBuiltinArchive = 1;
constexpr std::string_view kArchiveIds = "Data Type Archive IDs";

std::int64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

/// DataTypeUtilities.getNameWithoutConflict.
std::string_view without_conflict(std::string_view name) {
  const std::size_t at = name.find(".conflict");
  return at == std::string_view::npos ? name : name.substr(0, at);
}

bool pointer_or_array(program::TypeKind k) { return k == program::TypeKind::Pointer || k == program::TypeKind::Array; }

/// An auto-named typedef (TypedefDB.isAutoNamed).
bool auto_named(const program::DataTypeRecord& t) { return t.kind == program::TypeKind::Typedef && (t.flags & 1) != 0; }

/// DataTypeSynchronizer.namesAreEquivalent.
bool names_equivalent(const program::DataTypeRecord& a, const program::DataTypeRecord& b) {
  if (auto_named(a)) return auto_named(b);
  return !auto_named(b) && without_conflict(a.name) == without_conflict(b.name);
}

/// DataType.getDescription as hasChange compares it: a composite's or an enum's own, a typedef's
/// its base's, a function definition's the same for all. A built-in's is its own, and a pointer's
/// or an array's follows from what it is, so they stand in as their names.
std::string description_of(const program::DataTypeManager& types, std::int64_t id) {
  for (int hops = 0; hops < 64; ++hops) {
    const program::DataTypeRecord* t = types.find(id);
    if (t == nullptr) return {};
    switch (t->kind) {
      case program::TypeKind::Composite:
      case program::TypeKind::Enum: return t->description.value_or("");
      case program::TypeKind::Typedef: id = t->target; continue;
      case program::TypeKind::FunctionDef: return "Function Signature Data Type";
      default: return types.name(id);
    }
  }
  return {};
}

}  // namespace

SyncIndex::SyncIndex(const program::DataTypeManager& source) : source_(&source) {
  for (const program::DataTypeRecord& r : source.all()) {
    if (r.universal_id != 0 && r.source_archive == kLocalArchive) by_uid_.try_emplace(r.universal_id, &r);
  }
}

const program::DataTypeRecord* SyncIndex::type_of(const program::DataTypeRecord& client_type) const {
  if (client_type.universal_id == 0) return nullptr;
  const auto it = by_uid_.find(client_type.universal_id);
  return it != by_uid_.end() && it->second->kind == client_type.kind ? it->second : nullptr;
}

std::optional<std::int64_t> source_type_of(const program::DataTypeManager& client, std::int64_t id, const program::DataTypeManager& source) {
  // DataTypeSyncInfo: sourceDTM.getDataType(sourceDTM.getLocalSourceArchive(), dtId).
  const program::DataTypeRecord* t = client.find(id);
  if (t == nullptr || t->universal_id == 0) return std::nullopt;
  for (const program::DataTypeRecord& r : source.all()) {
    if (r.universal_id == t->universal_id && r.source_archive == kLocalArchive && r.kind == t->kind) return r.id;
  }
  return std::nullopt;
}

SyncState sync_state(const program::DataTypeRecord& ref, const SyncIndex* source) {
  // DataTypeSyncInfo.computeSyncState.
  if (source == nullptr) return SyncState::Unknown;
  const program::DataTypeRecord* src = source->type_of(ref);
  if (src == nullptr) return SyncState::Orphan;
  const bool update = src->last_change != ref.source_sync && ref.source_sync <= src->last_change;
  const bool commit = ref.last_change != ref.source_sync || ref.source_sync > src->last_change;
  if (update) return commit ? SyncState::Conflict : SyncState::Update;
  if (commit) return SyncState::Commit;
  return SyncState::InSync;
}

SyncState sync_state(const program::DataTypeManager& client, std::int64_t id, const program::DataTypeManager* source) {
  const program::DataTypeRecord* ref = client.find(id);
  if (ref == nullptr || source == nullptr) return SyncState::Unknown;
  const SyncIndex index(*source);
  return sync_state(*ref, &index);
}

SyncState tree_sync_state(const program::DataTypeManager& client, const program::DataTypeRecord& ref, const SyncIndex* source) {
  // getSyncStatus: no source, no universal id, or its own manager's: none to sync with.
  if (ref.source_archive == kLocalArchive || ref.source_archive == kBuiltinArchive || ref.source_archive == client.universal_id() || ref.universal_id == 0 ||
      pointer_or_array(ref.kind)) {
    return SyncState::Unknown;
  }
  if (source == nullptr) return ref.last_change != ref.source_sync ? SyncState::Commit : SyncState::InSync;
  return sync_state(ref, source);
}

std::vector<std::int64_t> associated_types(const program::DataTypeManager& client, std::int64_t archive_id) {
  std::vector<std::pair<std::string, std::int64_t>> found;
  for (const program::DataTypeRecord& r : client.all()) {
    if (r.source_archive != archive_id || pointer_or_array(r.kind)) continue;
    const std::string category = client.category_path(r.category);
    found.emplace_back((category == "/" ? std::string() : category) + "/" + r.name, r.id);
  }
  std::ranges::sort(found);
  std::vector<std::int64_t> out;
  out.reserve(found.size());
  for (const auto& [path, id] : found) out.push_back(id);
  return out;
}

bool can_update(SyncState state) { return state == SyncState::Update || state == SyncState::Conflict; }

bool can_commit(SyncState state) { return state == SyncState::Commit || state == SyncState::Conflict || state == SyncState::Orphan; }

Result<void> Editor::sync_name_and_description(std::int64_t id, const program::DataTypeManager& other, std::int64_t other_id) {
  // renameDataType and the description, unless a pointer or an array.
  const program::DataTypeRecord* mine = types().find(id);
  const program::DataTypeRecord* theirs = other.find(other_id);
  if (mine == nullptr || theirs == nullptr || pointer_or_array(mine->kind)) return {};
  const bool same_name = names_equivalent(*theirs, *mine);
  if (!same_name && !(auto_named(*theirs) && mine->kind == program::TypeKind::Typedef)) {
    // Its name there, or an unused .conflict one where that's taken here.
    std::string name = theirs->name;
    const std::string category = types().category_path(mine->category);
    const auto taken = [&](const std::string& n) {
      const std::string at = (category == "/" ? std::string() : category) + "/" + n;
      const program::DataTypeRecord* there = types().listed_named(at);
      return there != nullptr && there->id != id;
    };
    if (taken(name)) {
      const std::string base(without_conflict(name));
      name = base + ".conflict";
      for (int i = 1; taken(name); ++i) name = base + ".conflict" + std::to_string(i);
    }
    if (auto r = set_type_name(id, name); !r) return r;
  }
  const program::DataTypeRecord* now = types().find(id);
  if (now != nullptr && now->description != theirs->description && (now->kind == program::TypeKind::Composite || now->kind == program::TypeKind::Enum)) {
    if (auto r = set_type_description(id, theirs->description); !r) return r;
  }
  return {};
}

Result<std::int64_t> Editor::sync_update(std::int64_t id, const program::DataTypeManager& source) {
  // updateAssumingTransactionsOpen (Update, and Revert): the source's type resolved here with the
  // replace handler, named and described as there, and its change times its own.
  const std::optional<std::int64_t> there = source_type_of(types(), id, source);
  if (!there) return fail(Errc::NotFound, "Can't sync datatypes with missing source datatype.");
  const std::int64_t last = source.find(*there)->last_change;
  std::map<std::int64_t, DataTypePtr> made;
  auto type = archive_type(source, *there, made);
  if (!type) {
    release_archive_types(made);
    return std::unexpected(type.error());
  }
  auto resolved = resolve(*type, ConflictHandler::Replace);
  release_archive_types(made);
  if (!resolved) return resolved;
  if (auto r = sync_name_and_description(*resolved, source, *there); !r) return std::unexpected(r.error());
  if (auto r = set_type_times(*resolved, last, last); !r) return std::unexpected(r.error());
  return *resolved;
}

Result<std::int64_t> Editor::sync_commit_from(const program::DataTypeManager& client, std::int64_t client_id) {
  // commitAssumingTransactionsOpen, the source archive's side: the client's type (associated with
  // this archive first, sync_mark_committed) resolved here with the replace handler, named and
  // described as there, and its change time the client's.
  const program::DataTypeRecord* ref = client.find(client_id);
  if (ref == nullptr) return fail(Errc::NotFound, "no data type " + std::to_string(client_id));
  const std::int64_t last = ref->last_change;
  std::map<std::int64_t, DataTypePtr> made;
  auto type = archive_type(client, client_id, made);
  if (!type) {
    release_archive_types(made);
    return std::unexpected(type.error());
  }
  auto resolved = resolve(*type, ConflictHandler::Replace);
  release_archive_types(made);
  if (!resolved) return resolved;
  if (auto r = sync_name_and_description(*resolved, client, client_id); !r) return std::unexpected(r.error());
  if (auto r = set_type_times(*resolved, last, std::nullopt); !r) return std::unexpected(r.error());
  return *resolved;
}

Result<void> Editor::associate_type(std::int64_t id, const SourceArchive& archive, bool record) {
  // associateDataTypeWithArchive: the type and what it holds, those of this manager's own, given
  // the archive as their source, their change times now. Its type's source must be this manager's
  // own or the archive given, which, SourceArchiveDB not overriding equals, only this manager's
  // record of it can be.
  if (auto r = index_types(); !r) return r;
  const program::DataTypeManager& t = types();
  const program::DataTypeRecord* root = t.find(id);
  if (root == nullptr) return fail(Errc::NotFound, "The given datatype must exist in this DataTypeManager");
  const bool own = root->source_archive == kLocalArchive || root->source_archive == t.universal_id();
  if (!own && !(record && root->source_archive == archive.id)) return {};
  // resolveSourceArchive: a record for an archive this manager doesn't know yet.
  if (archive.id != manager_id() && archive.id != kBuiltinArchive && archive.id != kLocalArchive && writer_->find_table(kArchiveIds) != nullptr) {
    auto known = writer_->get(kArchiveIds, long_value(archive.id));
    if (!known) return std::unexpected(known.error());
    if (!*known) {
      Record r;
      r.key = long_value(archive.id);
      r.values = {archive.domain_file_id ? string_value(*archive.domain_file_id) : null_of(FieldKind::String), string_value(archive.name),
                  byte_value(static_cast<int>(archive.kind)), long_value(archive.last_sync), boolean_value(false)};
      if (auto w = writer_->put(kArchiveIds, r); !w) return w;
    }
  }
  // getContainedDataTypes.
  std::set<std::int64_t> seen;
  std::vector<std::int64_t> todo{id};
  std::vector<std::int64_t> contained;
  while (!todo.empty()) {
    const std::int64_t at = todo.back();
    todo.pop_back();
    if (at <= 0 || !seen.insert(at).second) continue;
    contained.push_back(at);
    if (const auto bits = t.bitfield(at)) {
      if (bits->base) todo.push_back(*bits->base);
      continue;
    }
    const program::DataTypeRecord* r = t.find(at);
    if (r == nullptr) continue;
    switch (r->kind) {
      case program::TypeKind::Pointer:
      case program::TypeKind::Array:
      case program::TypeKind::Typedef: todo.push_back(r->target); break;
      case program::TypeKind::Composite:
        for (const program::TypeComponent& c : r->components) todo.push_back(c.type);
        break;
      case program::TypeKind::FunctionDef:
        todo.push_back(r->target);
        for (const program::TypeParameter& p : r->params) todo.push_back(p.type);
        break;
      default: break;
    }
  }
  const std::int64_t when = now_ms();
  for (const std::int64_t at : contained) {
    // isSourceSettable: a stored type of this manager's own.
    const program::DataTypeRecord* r = t.find(at);
    if (r == nullptr || r->source_archive != kLocalArchive || pointer_or_array(r->kind) || r->kind == program::TypeKind::Builtin) continue;
    if (auto w = set_type_source(at, archive.id, r->universal_id); !w) return w;
    if (auto w = set_type_times(at, when, when); !w) return w;
  }
  ids_to_types_.clear();
  return {};
}

Result<void> Editor::sync_mark_committed(std::int64_t id) {
  // The client's side of a commit: refDT.setLastChangeTimeInSourceArchive(its last change).
  const program::DataTypeRecord* t = types().find(id);
  if (t == nullptr) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  return set_type_times(id, t->last_change, t->last_change);
}

Result<void> Editor::sync_times(std::int64_t id, const program::DataTypeManager& source) {
  // DataTypeSyncInfo.syncTimes.
  const std::optional<std::int64_t> there = source_type_of(types(), id, source);
  if (!there) return fail(Errc::InvalidArgument, "Can't sync datatypes with missing source datatype.");
  const std::int64_t last = source.find(*there)->last_change;
  return set_type_times(id, last, last);
}

Result<void> Editor::disassociate_type(std::int64_t id) {
  // DataTypeManagerDB.disassociate: no source archive, and an identity of its own.
  const program::DataTypeRecord* t = types().find(id);
  if (t == nullptr) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  if (t->source_archive == kLocalArchive || t->source_archive == kBuiltinArchive || t->source_archive == types().universal_id()) return {};
  if (auto r = set_type_source(id, kLocalArchive, new_universal_id()); !r) return r;
  ids_to_types_.clear();
  return note_type_change(id);
}

Result<void> Editor::mark_synchronized(const program::DataTypeManager& source) {
  // DataTypeSynchronizer.markSynchronized: the source archive's record here not dirty, its last
  // sync time the archive's own last change (getLastChangeTimeForMyManager).
  if (writer_->find_table(kArchiveIds) == nullptr) return {};
  auto row = writer_->get(kArchiveIds, long_value(source.universal_id()));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "no source archive " + source.manager_name());
  const auto own = source.source_archives().find(kLocalArchive);
  Record r = **row;
  r.values[4] = boolean_value(false);
  r.values[3] = long_value(own != source.source_archives().end() ? own->second.last_sync : 0);
  return writer_->put(kArchiveIds, r);
}

Result<bool> Editor::sync_has_change(std::int64_t id, const SyncIndex& source) {
  // hasChange: sourceDt.clone(refDtm).isEquivalent(refDt) after the names and descriptions.
  const program::DataTypeRecord* ref = types().find(id);
  if (ref == nullptr) return fail(Errc::NotFound, "no data type " + std::to_string(id));
  const program::DataTypeRecord* src = source.type_of(*ref);
  if (src == nullptr) return true;
  if (!pointer_or_array(ref->kind)) {
    if (!names_equivalent(*src, *ref)) return true;
    if (description_of(types(), id) != description_of(source.source(), src->id)) return true;
  }
  std::map<std::int64_t, DataTypePtr> made;
  auto theirs = archive_type(source.source(), src->id, made);
  if (!theirs) {
    release_archive_types(made);
    return std::unexpected(theirs.error());
  }
  auto same = equivalent(id, *theirs);
  release_archive_types(made);
  if (!same) return std::unexpected(same.error());
  return !*same;
}

Result<int> Editor::sync_clean(const program::DataTypeManager& source) {
  // findOutOfSynchDataTypes, then autoUpdateDataTypesThatHaveNoRealChanges.
  const SyncIndex index(source);
  int synced = 0, left = 0;
  for (const std::int64_t id : associated_types(types(), source.universal_id())) {
    const program::DataTypeRecord* ref = types().find(id);
    if (ref == nullptr) continue;
    const SyncState state = sync_state(*ref, &index);
    if (!can_update(state) && !can_commit(state)) continue;
    auto changed = sync_has_change(id, index);
    if (!changed) return std::unexpected(changed.error());
    if (*changed) {
      ++left;
      continue;
    }
    if (auto r = sync_times(id, source); !r) return std::unexpected(r.error());
    ++synced;
  }
  if (left == 0) {
    if (auto r = mark_synchronized(source); !r) return std::unexpected(r.error());
  }
  return synced;
}

Result<int> Editor::sync_refresh(const program::DataTypeManager& source) {
  if (auto r = sync_clean(source); !r) return std::unexpected(r.error());
  // fixSyncForDifferingDataTypes. What sync_clean synced reads as it was here, out of sync, but
  // it has no change, so it's passed over either way.
  const SyncIndex index(source);
  int fixed = 0;
  for (const std::int64_t id : associated_types(types(), source.universal_id())) {
    const program::DataTypeRecord* ref = types().find(id);
    if (ref == nullptr || sync_state(*ref, &index) != SyncState::InSync) continue;
    auto changed = sync_has_change(id, index);
    if (!changed) return std::unexpected(changed.error());
    if (!*changed) continue;
    if (auto r = set_type_times(id, ref->last_change, 0); !r) return std::unexpected(r.error());
    ++fixed;
  }
  if (fixed > 0 && writer_->find_table(kArchiveIds) != nullptr) {
    auto row = writer_->get(kArchiveIds, long_value(source.universal_id()));
    if (!row) return std::unexpected(row.error());
    if (*row) {
      Record r = **row;
      r.values[4] = boolean_value(true);
      r.values[3] = long_value(0);
      if (auto w = writer_->put(kArchiveIds, r); !w) return std::unexpected(w.error());
    }
  }
  return fixed;
}

Result<void> Editor::remove_source_archive(std::int64_t archive_id) {
  if (archive_id == kLocalArchive || archive_id == manager_id()) return fail(Errc::InvalidArgument, "Attempted to delete the local archive!");
  // disassociateAllDataTypes, then the record.
  for (const std::int64_t id : associated_types(types(), archive_id)) {
    if (auto r = disassociate_type(id); !r) return r;
  }
  if (writer_->find_table(kArchiveIds) == nullptr) return {};
  auto gone = writer_->erase(kArchiveIds, long_value(archive_id));
  if (!gone) return std::unexpected(gone.error());
  return {};
}

Result<void> Editor::rename_source_archive(std::int64_t archive_id, const std::string& name) {
  if (writer_->find_table(kArchiveIds) == nullptr) return fail(Errc::NotFound, "no source archives");
  auto row = writer_->get(kArchiveIds, long_value(archive_id));
  if (!row) return std::unexpected(row.error());
  if (!*row) return fail(Errc::NotFound, "no source archive " + std::to_string(archive_id));
  Record r = **row;
  r.values[1] = string_value(name);
  return writer_->put(kArchiveIds, r);
}

}  // namespace geryon::edit
