#include "geryon/base/java_char.hh"
#include "geryon/edit/editor.hh"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <limits>

#include "comment_history.hh"
#include "records.hh"
#include "type_resolve.hh"

namespace geryon::edit {

namespace {

using db::FieldKind;
using db::Record;
using db::Value;
using program::Address;
using namespace detail;

std::string user_name() {
  const char* name = std::getenv("USER");
  return name != nullptr ? name : "";
}

std::int64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

std::int32_t java_hash(std::string_view s) { return java_char::string_hash(s); }

// SymbolDatabaseAdapter.computeLocatorHash: Objects.hash(name, namespaceID) and the address.
Value locator_hash(std::string_view name, std::int64_t parent, std::int64_t address_key) {
  if (name.empty()) return null_of(FieldKind::Long);
  const auto u = static_cast<std::uint64_t>(parent);
  const auto long_hash = static_cast<std::int32_t>(u ^ (u >> 32));
  std::uint32_t h = 1;
  h = 31 * h + static_cast<std::uint32_t>(java_hash(name));
  h = 31 * h + static_cast<std::uint32_t>(long_hash);
  const auto wide = static_cast<std::int64_t>(static_cast<std::int32_t>(h));
  return long_value(static_cast<std::int64_t>((static_cast<std::uint64_t>(wide) << 32) | (static_cast<std::uint64_t>(address_key) & 0xffffffffULL)));
}

bool valid_code_point(const compat::Profile& profile, std::int32_t cp) {
  const auto ranges = profile.symbol_name_invalid;
  const auto it = std::ranges::upper_bound(ranges, cp, {}, &compat::CodePointRange::first);
  return it == ranges.begin() || std::prev(it)->last < cp;
}

std::size_t utf16_length(std::string_view s) {
  std::size_t n = 0;
  for (std::size_t i = 0; i < s.size(); ++i) {
    const auto b = static_cast<std::uint8_t>(s[i]);
    if ((b & 0xc0) != 0x80) n += b >= 0xf0 ? 2 : 1;
  }
  return n;
}


}  // namespace

Editor::Editor(program::Program& program, std::filesystem::path item_dir, std::unique_ptr<db::Writer> writer)
    : program_(&program), profile_(&program.profile()), manager_id_(program.db().database_id()), item_dir_(std::move(item_dir)), writer_(std::move(writer)) {
  read_profile_ids();
}

Editor::Editor(const compat::Profile& profile, std::string name, ArchiveKind kind, std::unique_ptr<db::Writer> writer)
    : profile_(&profile), archive_name_(std::move(name)), archive_kind_(kind), writer_(std::move(writer)) {
  if (auto latest = writer_->database(); latest) manager_id_ = (*latest)->database_id();
  read_profile_ids();
}

const std::string& Editor::manager_name() const { return program_ != nullptr ? program_->name() : archive_name_; }

void Editor::read_profile_ids() {
  const compat::Profile& prof = *profile_;
  const auto source = [&](std::string_view n, int fallback) { return compat::Profile::lookup(prof.source_types, n).value_or(fallback); };
  const auto type = [&](std::string_view n, int fallback) { return compat::Profile::lookup(prof.symbol_types, n).value_or(fallback); };
  user_source_ = source("USER_DEFINED", 0);
  default_source_ = source("DEFAULT", 2);
  analysis_source_ = source("ANALYSIS", 1);
  label_type_ = type("LABEL", 0);
  library_type_ = type("LIBRARY", 1);
  namespace_type_ = type("NAMESPACE", 3);
  class_type_ = type("CLASS", 4);
  function_type_ = type("FUNCTION", 5);
  parameter_type_ = type("PARAMETER", 6);
  local_type_ = type("LOCAL_VAR", 7);
  imported_source_ = source("IMPORTED", 3);
  ai_source_ = source("AI", 4);
  ref_external_ = ref_type("EXTERNAL_REF");
  ref_fall_through_ = ref_type("FALL_THROUGH");
  ref_indirection_ = ref_type("INDIRECTION");
  ref_data_ = ref_type("DATA");
  ref_data_ind_ = ref_type("DATA_IND");
  ref_read_ = ref_type("READ");
  ref_write_ = ref_type("WRITE");
  ref_read_write_ = ref_type("READ_WRITE");
  ref_read_ind_ = ref_type("READ_IND");
  ref_write_ind_ = ref_type("WRITE_IND");
  ref_read_write_ind_ = ref_type("READ_WRITE_IND");
  for (const std::string_view name : {"UNCONDITIONAL_CALL", "CONDITIONAL_CALL", "COMPUTED_CALL", "CALL_TERMINATOR", "COMPUTED_CALL_TERMINATOR",
                                      "CONDITIONAL_CALL_TERMINATOR", "CONDITIONAL_COMPUTED_CALL", "CALL_OVERRIDE_UNCONDITIONAL", "CALLOTHER_OVERRIDE_CALL"}) {
    ref_calls_.push_back(ref_type(name));
  }
}

Result<std::unique_ptr<Editor>> Editor::open(program::Program& program, std::filesystem::path item_dir, const db::StoreOptions& options) {
  const std::shared_ptr<db::Store>& store = program.db().store();
  if (store == nullptr) return fail(Errc::InvalidArgument, "the program's database can't be written");
  store->set_spill_dir(options.spill_dir);
  store->set_max_undos(options.max_undos);
  auto writer = db::Writer::open(store);
  if (!writer) return std::unexpected(writer.error());
  (*writer)->track_changes();
  return std::unique_ptr<Editor>(new Editor(program, std::move(item_dir), std::move(*writer)));
}

Result<std::unique_ptr<Editor>> Editor::open_archive(std::shared_ptr<db::Store> store, std::string name, ArchiveKind kind, const compat::Profile& profile,
                                                     const db::StoreOptions& options, std::filesystem::path item_dir) {
  if (store == nullptr) return fail(Errc::InvalidArgument, "the archive's database can't be written");
  store->set_spill_dir(options.spill_dir);
  store->set_max_undos(options.max_undos);
  auto writer = db::Writer::open(std::move(store));
  if (!writer) return std::unexpected(writer.error());
  (*writer)->track_changes();
  auto editor = std::unique_ptr<Editor>(new Editor(profile, std::move(name), kind, std::move(*writer)));
  editor->item_dir_ = std::move(item_dir);
  return editor;
}

namespace {

/// The memory map after a commit: read again when its blocks or what's behind them changed, its
/// chained buffers opened again when only bytes were written.
void refresh_memory(program::Program& p, const db::Changes& changes) {
  const auto structural = [](const db::RecordChange& c) {
    return c.table == "Memory Blocks" || c.table == "Sub Memory Blocks" || c.table == "File Bytes" || c.table == "Program";
  };
  if (changes.everything || std::ranges::any_of(changes.records, structural)) {
    (void)p.reload_memory();
  } else if (std::ranges::any_of(changes.records, [](const db::RecordChange& c) { return c.table == "Memory Bytes"; })) {
    (void)p.reopen_bytes();
  }
}

}  // namespace

void Editor::follow(program::Program& view, std::shared_ptr<const db::Database> snapshot, const db::Changes& changes) {
  view.adopt(std::move(snapshot));
  const auto touched = [&](auto&& wanted) { return changes.everything || std::ranges::any_of(changes.records, wanted); };
  if (touched([](const db::RecordChange& c) { return c.table == "Property Table"; })) (void)view.reload_options();
  if (touched([](const db::RecordChange& c) { return c.table == "Overlay Spaces"; })) {
    if (const db::TableInfo* table = view.db().find_table("Overlay Spaces"); table != nullptr) {
      std::vector<std::pair<std::int64_t, std::string>> overlays;
      (void)view.db().scan(*table, [&](const Record& r) {
        overlays.emplace_back(r.key.integer, r.values[0].bytes);
        return true;
      });
      view.addresses().match_overlays(overlays);
    }
  }
  if (touched([](const db::RecordChange& c) { return c.table == kAddressMap; })) (void)view.address_map().reread(view.db());
  if (touched([](const db::RecordChange& c) { return c.table == "Program"; })) {
    if (const db::TableInfo* table = view.db().find_table("Program"); table != nullptr) {
      (void)view.db().scan(*table, [&](const Record& r) {
        if (r.key.bytes == "Image Offset") view.set_image_base({view.addresses().default_space(), std::stoull(r.values[0].bytes, nullptr, 16)});
        if (r.key.bytes == "Compiler Spec ID" && r.values[0].bytes != view.compiler_spec_id()) (void)view.set_compiler_spec(r.values[0].bytes);
        return true;
      });
    }
  }
  refresh_memory(view, changes);
}

void Editor::use_program(program::Program& program) {
  if (&program == program_) return;
  program_ = &program;
  // Both hold the view they were read from: its address spaces, its registers.
  types_.reset();
  conventions_.reset();
}

namespace {

/// The tables a program's data types are kept in.
constexpr std::string_view kTypeTables[] = {"Built-in datatypes", "Pointers", "Arrays", "Typedefs", "Composite Data Types", "Component Data Types",
                                            "Enumeration Data Types", "Enumeration Values", "Function Definitions", "Function Parameters",
                                            "Categories", "Calling Conventions", "Data Type Archive IDs", "Default Settings", "Default Settings Names",
                                            "DataTypeManager"};

}  // namespace

void Editor::list_no_type_changes() {
  if (program_ == nullptr) {
    writer_->list_no_changes();
    return;
  }
  std::vector<std::string> tables(std::begin(kTypeTables), std::end(kTypeTables));
  tables.emplace_back("DT_PARENT_CHILD");  // which types hold which: read where it's needed, by none of the models
  writer_->list_no_changes(std::move(tables));
}

void Editor::refresh() {
  if (program_ == nullptr) {
    // An archive: only its types follow.
    refresh_types(writer_->changes());
    return;
  }
  auto latest = writer_->database();
  if (latest) program_->adopt(*latest);
  const auto& changed = writer_->changes().records;
  // A step that listed no changes (a header parse) touched everything.
  const bool all = writer_->changes().everything;
  if (all || std::ranges::any_of(changed, [](const db::RecordChange& c) { return c.table == "Property Table"; })) (void)program_->reload_options();
  // Undo and redo can take an overlay away or bring it back, and addresses have to read in it.
  if (all || std::ranges::any_of(changed, [](const db::RecordChange& c) { return c.table == "Overlay Spaces"; })) {
    std::vector<std::pair<std::int64_t, std::string>> overlays;
    (void)writer_->scan("Overlay Spaces", [&](const Record& r) {
      overlays.emplace_back(r.key.integer, r.values[0].bytes);
      return true;
    });
    program_->addresses().match_overlays(overlays);
    for (const auto& [id, name] : overlays) {
      if (program_->addresses().find(name) != nullptr) continue;
      if (auto r = writer_->get("Overlay Spaces", long_value(id)); r && r->has_value()) (void)program_->addresses().add_overlay(name, (**r).values[1].bytes, id);
    }
  }
  // Undo and redo can take the image base with them.
  if (all || std::ranges::any_of(changed, [](const db::RecordChange& c) { return c.table == "Program"; })) {
    if (auto info = writer_->get("Program", string_value("Image Offset")); info && info->has_value()) {
      program_->set_image_base({program_->addresses().default_space(), std::stoull((**info).values[0].bytes, nullptr, 16)});
    }
    // And the program's name (ProgramDB.refreshName).
    if (auto info = writer_->get("Program", string_value("Program Name")); info && info->has_value() && !(**info).values[0].bytes.empty()) {
      program_->set_name((**info).values[0].bytes);
    }
    // And the compiler spec Set Compiler Spec changed: its conventions and organization.
    if (auto info = writer_->get("Program", string_value("Compiler Spec ID")); info && info->has_value() && (**info).values[0].bytes != program_->compiler_spec_id()) {
      if (program_->set_compiler_spec((**info).values[0].bytes)) {
        conventions_.reset();
        forget_types();
      }
    }
  }
  refresh_memory(*program_, writer_->changes());
  // Prototypes this step made are in the map already. Anything else about them is an undo.
  if (all || std::ranges::any_of(changed, [&](const db::RecordChange& c) { return c.table == "Prototypes" && !prototypes_added_.contains(c.key.integer); })) {
    forget_prototypes();
  }
  prototypes_added_.clear();
  refresh_types(writer_->changes());
  // A specification extension added or gone: the calling conventions are read again.
  const auto extension = [](const db::RecordChange& c) { return c.table == "Property Table" && c.key.bytes.starts_with("Specification Extensions."); };
  if (all || std::ranges::any_of(changed, extension)) conventions_.reset();
}

void Editor::refresh_types(const db::Changes& changes) {
  // What's been read of the types follows the step's changes to them, or is read again.
  const std::vector<db::RecordChange>& changed = changes.records;
  if (changes.everything || std::ranges::any_of(kTypeTables, [&](std::string_view t) { return changes.unlisted_table(t); })) {
    new_types_.clear();
    types_.reset();
    type_index_.reset();
    conventions_.reset();
    return;
  }
  if (!new_types_.empty() || std::ranges::any_of(changed, [](const db::RecordChange& c) { return std::ranges::find(kTypeTables, c.table) != std::end(kTypeTables); })) {
    new_types_.clear();
    if (types_ && !types_->apply_changes(changed)) types_.reset();
    if (type_index_ && !update_type_index(changed)) type_index_.reset();
    conventions_.reset();
  }
}

Result<void> Editor::step(std::string name, const std::function<Result<void>()>& body, bool merge) {
  if (group_) {
    name = *group_;
    merge = merge || group_committed_;
  }
  if (auto r = writer_->begin(); !r) return r;
  // What the step writes and clears is its own: the program shows it once the step ends.
  written_.clear();
  cleared_.clear();
  struct Forget {
    Editor& e;
    ~Forget() {
      e.written_.clear();
      e.cleared_.clear();
    }
  } forget{*this};
  auto ids_before = ids_to_types_;
  Result<void> r;
  try {
    r = body();
  } catch (...) {
    // A Java exception out of the step: what it did stays, as Java's transaction keeps it.
    if (auto committed = commit_step(std::move(name), merge, std::move(ids_before)); !committed) writer_->abort();
    throw;
  }
  if (!r) {
    writer_->abort();
    new_types_.clear();
    ids_to_types_ = std::move(ids_before);  // as nothing happened
    type_index_.reset();
    if (!prototypes_added_.empty()) forget_prototypes();
    return r;
  }
  return commit_step(std::move(name), merge, std::move(ids_before));
}

Result<void> Editor::commit_step(std::string name, bool merge, std::map<std::pair<std::int64_t, std::int64_t>, std::int64_t> ids_before) {
  auto committed = writer_->commit(std::move(name), merge);
  if (!committed) {
    writer_->abort();
    ids_to_types_ = std::move(ids_before);
    return std::unexpected(committed.error());
  }
  if (*committed) {
    ++commits_;
    if (group_) group_committed_ = true;
    if (!merge || ids_before_steps_.empty()) ids_before_steps_.push_back(std::move(ids_before));
    ids_after_undone_.clear();
    // As many as undo keeps.
    const auto keep = static_cast<std::size_t>(std::max(writer_->max_undos(), 0));
    if (ids_before_steps_.size() > keep) ids_before_steps_.erase(ids_before_steps_.begin(), ids_before_steps_.end() - static_cast<std::ptrdiff_t>(keep));
  }
  refresh();
  return {};
}

Result<bool> Editor::after_undo_or_redo(Result<bool> r) {
  if (!r || !*r) return r;
  refresh();
  // Address segments added by a step go and come back with it.
  const auto& records = writer_->changes().records;
  if (program_ != nullptr &&
      (writer_->changes().everything || std::ranges::any_of(records, [](const db::RecordChange& c) { return c.table == kAddressMap; }))) {
    if (auto read = program_->address_map().reread(program_->db()); !read) return std::unexpected(read.error());
  }
  return r;
}

Result<bool> Editor::undo() {
  auto r = after_undo_or_redo(writer_->undo());
  if (r && *r) {
    ids_after_undone_.push_back(std::move(ids_to_types_));
    if (!ids_before_steps_.empty()) {
      ids_to_types_ = std::move(ids_before_steps_.back());
      ids_before_steps_.pop_back();
    } else {
      ids_to_types_.clear();
    }
  }
  return r;
}

Result<bool> Editor::redo() {
  auto r = after_undo_or_redo(writer_->redo());
  if (r && *r) {
    ids_before_steps_.push_back(std::move(ids_to_types_));
    if (!ids_after_undone_.empty()) {
      ids_to_types_ = std::move(ids_after_undone_.back());
      ids_after_undone_.pop_back();
    } else {
      ids_to_types_.clear();
    }
  }
  return r;
}

Result<void> Editor::write_version(const db::SaveOptions& options) {
  if (item_dir_.empty()) return fail(Errc::InvalidArgument, "a file archive is saved whole (save_file_archive)");
  if (writer_->changed()) {
    if (auto r = update_metadata(); !r) return r;
  }
  return writer_->save(item_dir_, options);
}

Result<void> Editor::save(const db::SaveOptions& options) {
  if (auto r = write_version(options); !r) return r;
  refresh();
  return {};
}

Result<bool> Editor::recover() {
  auto r = writer_->recover(item_dir_);
  if (r && *r) refresh();
  return r;
}

Result<void> Editor::set_option(std::string_view list, std::string_view name, int type, const std::string& value) {
  Record r;
  r.key = string_value(std::string(list) + "." + std::string(name));
  r.values.push_back(string_value(value));
  r.values.push_back(byte_value(type));
  return writer_->put("Property Table", r);
}

Result<void> Editor::remove_option(std::string_view list, std::string_view name) {
  auto gone = writer_->erase("Property Table", string_value(std::string(list) + "." + std::string(name)));
  if (!gone) return std::unexpected(gone.error());
  return {};
}

Result<std::int64_t> Editor::address_key(Address address) {
  program::AddressMap& map = program_->address_map();
  if (auto key = map.key_of(address)) return *key;
  // AddressMapDB.getBaseAddressIndex with INDEX_CREATE: a new segment, at the next index.
  const Address base = map.base_for(address);
  Record r;
  r.key = long_value(static_cast<std::int64_t>(map.bases().size()));
  r.values.push_back(string_value(base.space->name));
  Value segment;
  segment.kind = FieldKind::Int;
  segment.integer = static_cast<std::int64_t>(base.offset >> 32);
  r.values.push_back(segment);
  Value deleted;
  deleted.kind = FieldKind::Boolean;
  r.values.push_back(deleted);
  if (auto w = writer_->put(kAddressMap, r); !w) return std::unexpected(w.error());
  map.add_base(base);
  return *map.key_of(address);
}

// FunctionSymbol.doGetParentNamespace: a default thunk sits where what it thunks sits.
std::int64_t Editor::parent_of(const Record& record) {
  if (static_cast<int>(record.values[kType].integer) == function_type_ && source_of(record) == default_source_ &&
      writer_->find_table(kThunkFunctions) != nullptr) {
    auto thunk = writer_->get(kThunkFunctions, record.key);
    if (thunk && thunk->has_value()) {
      auto target = symbol((**thunk).values[0].integer);
      if (target) return parent_of(*target);
    }
  }
  return record.values[kParent].integer;
}

int Editor::source_of(const Record& record) const {
  const int flags = static_cast<int>(record.values[kFlags].integer);
  return (flags & kSourceLowBits) | ((flags & kSourceHighBit) != 0 ? 0x4 : 0);
}

// FunctionSymbol.doGetName: a default thunk goes by what it thunks.
std::string Editor::symbol_name(const Record& record) {
  if (!record.values[kName].bytes.empty() || static_cast<int>(record.values[kType].integer) != function_type_) return record.values[kName].bytes;
  if (writer_->find_table(kThunkFunctions) != nullptr) {
    auto thunk = writer_->get(kThunkFunctions, record.key);
    if (thunk && thunk->has_value()) {
      auto target = symbol((**thunk).values[0].integer);
      if (target) {
        std::string name = symbol_name(*target);
        const bool target_thunk = [&] {
          auto end = thunk_end(target->key.integer);
          return end && *end != target->key.integer;
        }();
        return source_of(*target) == default_source_ && !target_thunk ? "thunk_" + name : name;
      }
    }
  }
  return program::default_function_name(*program_, program_->decode(record.values[kAddress].integer));
}

bool Editor::is_primary(const Record& record) const {
  const int type = static_cast<int>(record.values[kType].integer);
  if (type == function_type_) return true;
  if (type != label_type_) return false;
  return source_of(record) == default_source_ || !record.values[kPrimary].null;
}

Result<void> Editor::check_name(std::string_view name) const {
  // SymbolUtilities.validateName's InvalidInputException messages, which loaders log as Java's do.
  if (name.empty()) return fail(Errc::InvalidArgument, "Symbol name can't be empty string");
  if (utf16_length(name) > kMaxNameLength) {
    return fail(Errc::InvalidArgument, "Symbol name exceeds maximum length of " + std::to_string(kMaxNameLength) + ", length=" + std::to_string(utf16_length(name)));
  }
  for (std::size_t i = 0; i < name.size();) {
    const auto lead = static_cast<std::uint8_t>(name[i]);
    const int extra = lead < 0x80 ? 0 : (lead >> 5) == 6 ? 1 : (lead >> 4) == 14 ? 2 : (lead >> 3) == 30 ? 3 : 0;
    std::int32_t cp = extra == 0 ? lead : lead & (0x3f >> extra);
    for (int n = 1; n <= extra && i + static_cast<std::size_t>(n) < name.size(); ++n) {
      cp = (cp << 6) | (static_cast<std::uint8_t>(name[i + static_cast<std::size_t>(n)]) & 0x3f);
    }
    if (!valid_code_point((*profile_), cp)) return fail(Errc::InvalidArgument, "Symbol name contains invalid characters: " + std::string(name));
    i += static_cast<std::size_t>(extra) + 1;
  }
  return {};
}

Result<db::Record> Editor::symbol(std::int64_t id) {
  auto r = writer_->get(kSymbols, long_value(id));
  if (!r) return std::unexpected(r.error());
  if (!r->has_value()) return fail(Errc::NotFound, "no symbol " + std::to_string(id));
  return std::move(**r);
}

Result<std::vector<db::Record>> Editor::symbols_at(std::int64_t key) {
  auto ids = writer_->keys_where(kSymbols, static_cast<int>(kAddress), long_value(key));
  if (!ids) return std::unexpected(ids.error());
  std::vector<Record> out;
  std::size_t primary = 0;
  for (const Value& id : *ids) {
    auto r = symbol(id.integer);
    if (!r) return std::unexpected(r.error());
    if (!out.empty() && is_primary(*r)) primary = out.size();
    out.push_back(std::move(*r));
  }
  if (primary != 0) std::swap(out[0], out[primary]);
  return out;
}

Result<void> Editor::set_external_data_type(std::int64_t id, const TypeSpec& type) {
  auto resolved = resolve_type(type);
  if (!resolved) return std::unexpected(resolved.error());
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  r->values[kDataType] = long_value(*resolved);
  return write_symbol(*r);
}

Result<void> Editor::write_symbol(Record& record) {
  record.values[kHash] = locator_hash(record.values[kName].bytes, record.values[kParent].integer, record.values[kAddress].integer);
  return writer_->put(kSymbols, record);
}

Result<db::Record> Editor::new_symbol(std::string_view name, std::int64_t parent, std::int64_t address_key, int type, bool primary, int source) {
  auto next = writer_->next_key(kSymbols);
  if (!next) return std::unexpected(next.error());
  const db::TableInfo* table = writer_->find_table(kSymbols);
  Record r;
  r.key = long_value(*next == 0 ? 1 : *next);
  for (const db::Column& c : table->schema.columns) r.values.push_back(null_of(c.type.kind));
  r.values[kName] = string_value(name);
  r.values[kAddress] = long_value(address_key);
  r.values[kParent] = long_value(parent);
  Value type_value;
  type_value.kind = FieldKind::Byte;
  type_value.integer = type;
  r.values[kType] = type_value;
  Value flags;
  flags.kind = FieldKind::Byte;
  flags.integer = (source & kSourceLowBits) | ((source & 0x4) != 0 ? kSourceHighBit : 0);
  r.values[kFlags] = flags;
  if (primary) r.values[kPrimary] = long_value(address_key);
  if (auto w = write_symbol(r); !w) return std::unexpected(w.error());
  return r;
}

Result<void> Editor::add_label_history(std::int64_t key, int action, std::string_view text) {
  auto next = writer_->next_key(kLabelHistory);
  if (!next) return std::unexpected(next.error());
  Record r;
  r.key = long_value(*next);
  r.values.push_back(long_value(key));
  Value act;
  act.kind = FieldKind::Byte;
  act.integer = action;
  r.values.push_back(act);
  r.values.push_back(string_value(text));
  r.values.push_back(string_value(user_name()));
  r.values.push_back(long_value(now_ms()));
  return writer_->put(kLabelHistory, r);
}

Result<bool> Editor::in_function(std::int64_t parent) {
  for (std::int64_t id = parent; id != kGlobalNamespace;) {
    auto r = symbol(id);
    if (!r) return std::unexpected(r.error());
    if (static_cast<int>(r->values[kType].integer) == function_type_) return true;
    id = r->values[kParent].integer;
  }
  return false;
}

Result<std::vector<std::string>> Editor::label_names_at(Address address) {
  std::vector<std::string> out;
  auto key = program_->address_map().key_of(address);
  if (!key) return out;
  auto here = symbols_at(*key);
  if (!here) return std::unexpected(here.error());
  for (const Record& r : *here) {
    if (static_cast<int>(r.values[kType].integer) == label_type_) out.push_back(symbol_name(r));
  }
  return out;
}

Result<std::optional<std::int64_t>> Editor::find_symbol(Address address, std::string_view name, std::optional<std::int64_t> parent) {
  auto key = program_->address_map().key_of(address);
  if (!key) return std::optional<std::int64_t>{};
  auto here = symbols_at(*key);
  if (!here) return std::unexpected(here.error());
  for (const Record& r : *here) {
    if (symbol_name(r) == name && (!parent || r.values[kParent].integer == *parent)) return std::optional<std::int64_t>{r.key.integer};
  }
  return std::optional<std::int64_t>{};
}

Result<void> Editor::set_symbol_source(std::int64_t id, int source) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  const std::string name = symbol_name(*r);
  const Address at = program_->decode(r->values[kAddress].integer);
  if (source == default_source_ && static_cast<int>(r->values[kType].integer) == label_type_ && at.valid() && at.space->is_memory()) {
    return fail(Errc::InvalidArgument, "Can't set source to DEFAULT for symbol '" + name + "' since it is a Label symbol type.");
  }
  const int old = source_of(*r);
  if (old == source) return {};
  if (source == default_source_ || old == default_source_) {
    return fail(Errc::InvalidArgument, "Can't change between DEFAULT and non-default symbol. Symbol is " + name + " @ " + program::ghidra_address_string(at) + ".");
  }
  const int flags = static_cast<int>(r->values[kFlags].integer) & ~(kSourceLowBits | kSourceHighBit);
  r->values[kFlags].integer = flags | (source & kSourceLowBits) | ((source & 0x4) != 0 ? kSourceHighBit : 0);
  return write_symbol(*r);
}

Result<std::optional<std::int64_t>> Editor::find_namespace(std::int64_t parent, std::string_view name, bool functions) {
  auto ids = writer_->keys_where(kSymbols, static_cast<int>(kName), string_value(name));
  if (!ids) return std::unexpected(ids.error());
  for (const Value& id : *ids) {
    auto r = symbol(id.integer);
    if (!r) return std::unexpected(r.error());
    const int type = static_cast<int>(r->values[kType].integer);
    if (r->values[kParent].integer == parent && (type == namespace_type_ || type == class_type_ || (functions && type == function_type_) || type == library_type_)) {
      return std::optional<std::int64_t>{id.integer};
    }
  }
  return std::optional<std::int64_t>{};
}

Result<std::optional<std::int64_t>> Editor::find_namespace_at(std::int64_t parent, std::string_view name, std::optional<Address> address) {
  auto ids = writer_->keys_where(kSymbols, static_cast<int>(kName), string_value(name));
  if (!ids) return std::unexpected(ids.error());
  std::vector<Record> named;
  for (const Value& id : *ids) {
    auto r = symbol(id.integer);
    if (!r) return std::unexpected(r.error());
    if (r->values[kParent].integer == parent) named.push_back(std::move(*r));
  }
  if (address) {
    for (const Record& r : named) {
      if (static_cast<int>(r.values[kType].integer) != function_type_) continue;
      auto body = body_of(r.key.integer);
      if (!body) return std::unexpected(body.error());
      for (const auto& [first, last] : *body) {
        if (first.space == address->space && first <= *address && *address <= last) return std::optional<std::int64_t>{r.key.integer};
      }
    }
  }
  for (const Record& r : named) {
    const int type = static_cast<int>(r.values[kType].integer);
    if (type == namespace_type_ || type == class_type_ || type == library_type_) return std::optional<std::int64_t>{r.key.integer};
  }
  return std::optional<std::int64_t>{};
}

Result<std::int64_t> Editor::create_label(Address address, std::string_view name, std::int64_t parent, int source) {
  if (auto r = check_name(name); !r) return std::unexpected(r.error());
  auto key = address_key(address);
  if (!key) return std::unexpected(key.error());
  auto here = symbols_at(*key);
  if (!here) return std::unexpected(here.error());
  for (const Record& r : *here) {
    if (symbol_name(r) == name && r.values[kParent].integer == parent) return r.key.integer;
  }
  // A function still named by default takes the name, unless it's for inside a function.
  for (const Record& r : *here) {
    if (static_cast<int>(r.values[kType].integer) != function_type_ || source_of(r) != default_source_) continue;
    auto inside = in_function(parent);
    if (!inside) return std::unexpected(inside.error());
    if (*inside) break;
    if (auto done = set_name_and_parent(r, name, parent, source, false); !done) return std::unexpected(done.error());
    return r.key.integer;
  }
  const bool primary = !std::ranges::any_of(*here, [&](const Record& r) { return is_primary(r); });
  auto created = new_symbol(name, parent, *key, label_type_, primary, source);
  if (!created) return std::unexpected(created.error());
  if (auto r = add_label_history(*key, kHistoryAdd, name); !r) return std::unexpected(r.error());
  return created->key.integer;
}

Result<bool> Editor::descends_from(std::int64_t parent, std::int64_t id) {
  for (std::int64_t at = parent; at != kGlobalNamespace;) {
    if (at == id) return true;
    auto r = symbol(at);
    if (!r) return std::unexpected(r.error());
    at = r->values[kParent].integer;
  }
  return false;
}

Result<void> Editor::check_register_label(const Record& record) {
  if (static_cast<int>(record.values[kType].integer) != label_type_) return {};
  const Address address = program_->decode(record.values[kAddress].integer);
  const std::string name = symbol_name(record);
  const program::Register* reg = program_->registers().find(name);
  if (reg != nullptr && reg->name == name && address.valid() && reg->space != nullptr && reg->space->name == address.space->name &&
      reg->offset == address.offset) {
    return fail(Errc::InvalidArgument, "Register symbol may not be renamed");
  }
  return {};
}

Result<void> Editor::set_name_and_parent(Record record, std::string_view name, std::int64_t parent, int source, bool check_duplicates) {
  if (auto r = check_register_label(record); !r) return r;
  const int type = static_cast<int>(record.values[kType].integer);
  const Address address = program_->decode(record.values[kAddress].integer);
  const bool is_function = type == function_type_;
  // validateNameSource: FunctionSymbol's and CodeSymbol's. An external one's name back to empty
  // or a reserved one (EXT_…) is a default name.
  const bool external = address.space != nullptr && address.space->type == program::SpaceType::External;
  if (is_function) {
    if (name.empty() || (external ? is_reserved_name(name) : name == program::default_function_name(*program_, address))) {
      source = default_source_;
    } else if (source == default_source_) {
      source = analysis_source_;
    }
  } else if (type == label_type_ && !external && source == default_source_) {
    source = analysis_source_;
  } else if (type == label_type_ && external && (name.empty() || is_reserved_name(name))) {
    source = default_source_;
  }
  const bool is_variable = type == parameter_type_ || type == local_type_;
  program::VariableStorage storage;
  if (is_variable) {
    auto stored = storage_of(record);
    if (!stored) return std::unexpected(stored.error());
    storage = *stored;
    // VariableSymbolDB.validateNameSource, whose first test isn't only for parameters: a local
    // given a default parameter's name ("param_2") goes back to its own default name too.
    if (program::is_default_parameter_name(name) || (type == local_type_ && program::is_default_local_name(*program_, name, storage))) source = default_source_;
  }
  const auto name_of = [&](const Record& r) { return is_variable ? variable_name(r, storage) : symbol_name(r); };
  const bool moved = parent_of(record) != parent;
  if (moved) {
    auto circular = descends_from(parent, record.key.integer);
    if (!circular) return std::unexpected(circular.error());
    if (*circular) return fail(Errc::InvalidArgument, "that namespace is inside this symbol");
    auto valid = valid_parent(record, parent);
    if (!valid) return std::unexpected(valid.error());
    if (!*valid) {
      auto full = namespace_full_name(parent);
      if (!full) return std::unexpected(full.error());
      return fail(Errc::InvalidArgument, "Namespace \"" + *full + "\" is not valid for symbol " + symbol_name(record));
    }
  }
  const std::string old_name = name_of(record);
  bool renamed = true;
  std::string new_name(name);
  if (source == default_source_) {
    if (source_of(record) == default_source_ && !moved) return {};
    new_name.clear();
  } else {
    if (auto r = check_name(new_name); !r) return r;
    renamed = old_name != new_name;
    if (!moved && !renamed) return {};
    if (check_duplicates && is_variable) {
      if (auto r = check_variable_name(parent, new_name, record.key.integer); !r) return r;
    } else if (check_duplicates) {
      auto here = symbols_at(record.values[kAddress].integer);
      if (!here) return std::unexpected(here.error());
      for (const Record& r : *here) {
        // Not the symbol itself: a default thunk's name is its thunked function's, which it may
        // be given to keep where it moves (Java's stored name is empty, so it never meets itself).
        if (r.key.integer == record.key.integer) continue;
        if (symbol_name(r) == new_name && r.values[kParent].integer == parent) {
          return fail(Errc::InvalidArgument, "a symbol named " + new_name + " is already at this address");
        }
      }
      if (type == namespace_type_ || type == class_type_ || type == library_type_) {
        auto clash = find_namespace(parent, new_name);
        if (!clash) return std::unexpected(clash.error());
        if (clash->has_value()) return fail(Errc::InvalidArgument, "a namespace named " + new_name + " already exists there");
      }
    }
  }
  const std::int64_t old_parent = parent_of(record);
  const int old_source = source_of(record);
  // An import linked from <EXTERNAL> to the library it's found in keeps its name: linking, not a
  // replaced name.
  bool linked = false;
  if (moved && !renamed && address.space != nullptr && address.space->type == program::SpaceType::External) {
    auto from = symbol(old_parent);
    auto to = symbol(parent);
    linked = from && to && static_cast<int>(from->values[kType].integer) == library_type_ && name_of(*from) == "<EXTERNAL>" &&
             static_cast<int>(to->values[kType].integer) == library_type_;
  }
  if ((type == label_type_ || is_function) && (renamed || moved) && !linked && !may_replace(old_source, "name", address, old_name, new_name)) return {};
  record.values[kParent] = long_value(parent);
  record.values[kName] = string_value(new_name);
  if (renamed && external && (type == label_type_ || is_function)) {
    // ExternalLocationDB.saveOriginalNameIfNeeded, on a name changed.
    auto old_ns = symbol(old_parent);
    const bool in_library = old_ns && static_cast<int>(old_ns->values[kType].integer) == library_type_;
    if (!record.values[kOriginalName].null && record.values[kOriginalName].bytes == new_name) {
      record.values[kOriginalName] = null_of(FieldKind::String);
    } else if (in_library && source != default_source_ && old_source == imported_source_ && record.values[kOriginalName].null) {
      record.values[kOriginalName] = string_value(old_name);
    }
  }
  const int flags = static_cast<int>(record.values[kFlags].integer) & ~(kSourceLowBits | kSourceHighBit);
  record.values[kFlags].integer = flags | (source & kSourceLowBits) | ((source & 0x4) != 0 ? kSourceHighBit : 0);
  if (auto r = write_symbol(record); !r) return r;
  if (renamed) {
    if (auto r = add_label_history(record.values[kAddress].integer, kHistoryRename, old_name + " to " + name_of(record)); !r) return r;
  }
  return {};
}

bool Editor::may_replace(int source, std::string_view kind, Address address, std::string_view before, std::string_view after) {
  if (writer_row_ == nullptr || source == default_source_) return true;
  const ItemState state = source == user_source_ ? ItemState::Human : source == imported_source_ ? ItemState::Imported
                          : source == analysis_source_                                            ? ItemState::Analysis
                                                                                                  : ItemState::AiUnreviewed;
  const bool allowed = writer_row_->allows(state);
  // An analyzer redoing what analysis did isn't worth keeping.
  if (allowed && state == ItemState::Analysis) return true;
  overwritten_.push_back({std::string(kind), address, program::ghidra_address_string(address), std::string(before), std::string(after), source, writer_name_,
                          allowed ? std::string(item_state_name(state)) : "kept"});
  return allowed;
}

Result<void> Editor::rename_symbol(std::int64_t id, std::string_view name, int source) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  const std::int64_t parent = parent_of(*r);
  return set_name_and_parent(std::move(*r), name, parent, source, true);
}

// Namespace.isExternal: a library, what's in one, and an external function.
Result<bool> Editor::namespace_external(std::int64_t id) {
  for (int depth = 0; id != 0 && depth < 64; ++depth) {
    auto r = symbol(id);
    if (!r) return std::unexpected(r.error());
    const int type = static_cast<int>(r->values[kType].integer);
    if (type == library_type_) return true;
    if (type == function_type_) {
      const Address at = program_->decode(r->values[kAddress].integer);
      return at.space != nullptr && at.space->type == program::SpaceType::External;
    }
    id = r->values[kParent].integer;
  }
  return false;
}

// SymbolType.isValidParent, for a symbol moving into `parent` (of this program: the editor
// takes no other's).
Result<bool> Editor::valid_parent(const Record& record, std::int64_t parent) {
  const int type = static_cast<int>(record.values[kType].integer);
  auto parent_record = parent != 0 ? symbol(parent) : Result<Record>(Record{});
  if (!parent_record) return std::unexpected(parent_record.error());
  const int parent_type = parent != 0 ? static_cast<int>(parent_record->values[kType].integer) : -1;
  if (type == parameter_type_ || type == local_type_) return parent_type == function_type_;
  if (type == library_type_) return parent == 0;
  auto external_parent = namespace_external(parent);
  if (!external_parent) return std::unexpected(external_parent.error());
  const Address address = program_->decode(record.values[kAddress].integer);
  const bool external_address = address.space != nullptr && address.space->type == program::SpaceType::External;
  // Namespace.isExternal of the symbol itself, for a namespace or class (NO_ADDRESS).
  const auto external_symbol = [&]() -> Result<bool> { return namespace_external(record.values[kParent].integer); };
  // None in a function, at any depth.
  const auto under_function = [&]() -> Result<bool> {
    std::int64_t at = parent;
    for (int depth = 0; at != 0 && depth < 64; ++depth) {
      auto r = symbol(at);
      if (!r) return std::unexpected(r.error());
      if (static_cast<int>(r->values[kType].integer) == function_type_) return true;
      at = r->values[kParent].integer;
    }
    return false;
  };
  if (type == label_type_) {
    if (external_address != *external_parent) return false;
    return !(parent_type == function_type_ && *external_parent);
  }
  if (type == function_type_ || type == class_type_) {
    if (type == function_type_ && external_address != *external_parent) return false;
    if (type == class_type_) {
      auto own = external_symbol();
      if (!own) return std::unexpected(own.error());
      if (*own != *external_parent) return false;
    }
    auto inside = under_function();
    if (!inside) return std::unexpected(inside.error());
    return !*inside;
  }
  if (type == namespace_type_) {
    auto own = external_symbol();
    if (!own) return std::unexpected(own.error());
    return *own == *external_parent;
  }
  return true;
}

Result<void> Editor::rename_and_move_symbol(std::int64_t id, std::string_view name, std::int64_t parent, int source) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  return set_name_and_parent(std::move(*r), name, parent, source, true);
}

Result<void> Editor::move_symbol(std::int64_t id, std::int64_t parent) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  const std::string name = symbol_name(*r);
  const int source = source_of(*r);
  return set_name_and_parent(std::move(*r), name, parent, source, true);
}

Result<bool> Editor::make_primary(Record record) {
  if (is_primary(record)) return false;
  auto here = symbols_at(record.values[kAddress].integer);
  if (!here) return std::unexpected(here.error());
  for (Record& old : *here) {
    if (!is_primary(old)) continue;
    if (static_cast<int>(old.values[kType].integer) == function_type_) return false;
    old.values[kPrimary] = null_of(FieldKind::Long);
    if (auto r = write_symbol(old); !r) return std::unexpected(r.error());
  }
  record.values[kPrimary] = record.values[kAddress];
  if (auto r = write_symbol(record); !r) return std::unexpected(r.error());
  return true;
}

Result<void> Editor::set_pinned(std::int64_t id, bool pinned) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  const std::int64_t flags = r->values[kFlags].integer;
  const std::int64_t wanted = pinned ? flags | kPinnedFlag : flags & ~static_cast<std::int64_t>(kPinnedFlag);
  if (wanted == flags) return {};
  r->values[kFlags] = byte_value(static_cast<int>(wanted));
  return writer_->put(kSymbols, *r);
}

Result<bool> Editor::set_primary(std::int64_t id) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  if (static_cast<int>(r->values[kType].integer) != label_type_) return false;
  return make_primary(std::move(*r));
}

Result<void> Editor::set_label_primary(std::int64_t id) {
  // SetLabelPrimaryCmd.
  auto label = symbol(id);
  if (!label) return std::unexpected(label.error());
  const std::int64_t key = label->values[kAddress].integer;
  auto here = symbols_at(key);
  if (!here) return std::unexpected(here.error());
  const Record* old = nullptr;
  for (const Record& r : *here) {
    if (is_primary(r)) old = &r;
  }
  const Address at = program_->decode(key);
  if (old == nullptr) return fail(Errc::NotFound, "No Symbols at address: " + program::ghidra_address_string(at));
  if (static_cast<int>(old->values[kType].integer) != function_type_) {
    auto r = set_primary(id);
    if (!r) return std::unexpected(r.error());
    return {};
  }
  if (old->key.integer == id) return {};  // the function's symbol is primary already
  // The function keeps its symbol, under the label's name; the label goes, and comes back
  // with the function's old name.
  const Record function = *old;
  const std::string old_name = symbol_name(function);
  const int old_source = source_of(function);
  std::int64_t old_parent = function.values[kParent].integer;
  std::int64_t parent = label->values[kParent].integer;
  if (parent == function.key.integer) {
    // A local label promoted: the names change places, the namespaces don't.
    old_parent = parent;
    parent = function.values[kParent].integer;
  }
  const int label_source = source_of(*label);
  const std::string name = symbol_name(*label);
  if (auto r = delete_symbol(*label); !r) return std::unexpected(r.error());
  if (auto r = rename_and_move_symbol(function.key.integer, name, parent, label_source); !r) return r;
  auto renamed = symbol(function.key.integer);
  if (!renamed) return std::unexpected(renamed.error());
  if (old_source != default_source_ && source_of(*renamed) != default_source_) {
    if (auto r = create_label(at, old_name, old_parent, old_source); !r) return std::unexpected(r.error());
  }
  return {};
}

Result<bool> Editor::delete_symbol(const Record& record) {
  const int type = static_cast<int>(record.values[kType].integer);
  if (type == function_type_) return delete_function(record.key.integer);
  const std::int64_t key = record.values[kAddress].integer;
  const std::string name = symbol_name(record);
  const bool primary = is_primary(record);
  if (type == label_type_) {
    // CodeSymbol.delete: the references to an external location go with it.
    const Address at = program_->decode(key);
    const bool external = at.valid() && at.space->type == program::SpaceType::External;
    if (auto r = external ? remove_references_to(at) : release_references(record); !r) return std::unexpected(r.error());
  }
  auto children = writer_->keys_where(kSymbols, static_cast<int>(kParent), record.key);
  if (!children) return std::unexpected(children.error());
  // A namespace goes before what's in it, for its functions then leave no labels behind in it
  // (SymbolDB.isDeleting). They go whole: a function without a symbol is lost when the program is
  // opened again.
  auto removed = writer_->erase(kSymbols, record.key);
  if (!removed) return removed;
  for (const Value& child : *children) {
    auto c = writer_->get(kSymbols, child);
    if (!c) return std::unexpected(c.error());
    if (!c->has_value()) continue;  // a thunk, gone with the function it goes on to
    if (auto r = delete_symbol(**c); !r) return r;
  }
  if (type == library_type_) {
    // LibrarySymbol.delete: the libraries left take their places in the search order again
    // (assignLibraryOrdinals), each written where it changed.
    std::vector<Record> libraries;
    auto scanned = writer_->scan(kSymbols, [&](const Record& r) {
      if (static_cast<int>(r.values[kType].integer) == library_type_) libraries.push_back(r);
      return true;
    });
    if (!scanned) return std::unexpected(scanned.error());
    const auto stored = [](const Record& r) { return r.values[kLibraryOrdinal].null ? std::int64_t{-1} : r.values[kLibraryOrdinal].integer; };
    std::ranges::sort(libraries, [&](const Record& x, const Record& y) { return std::pair{stored(x), x.key.integer} < std::pair{stored(y), y.key.integer}; });
    for (std::size_t i = 0; i < libraries.size(); ++i) {
      if (stored(libraries[i]) == static_cast<std::int64_t>(i)) continue;
      libraries[i].values[kLibraryOrdinal] = int_value(static_cast<int>(i));
      if (auto w = write_symbol(libraries[i]); !w) return std::unexpected(w.error());
    }
  }
  if (primary && type == label_type_) {
    auto left = symbols_at(key);
    if (!left) return std::unexpected(left.error());
    if (!left->empty() && source_of(left->front()) != default_source_) {
      if (auto r = make_primary(left->back()); !r) return r;
    }
  }
  if (type == label_type_) {
    if (auto r = add_label_history(key, kHistoryRemove, name); !r) return std::unexpected(r.error());
  }
  return true;
}

Result<bool> Editor::remove_symbol(std::int64_t id) {
  auto r = symbol(id);
  if (!r) return std::unexpected(r.error());
  if (static_cast<int>(r->values[kType].integer) != function_type_) return delete_symbol(*r);
  // A function stays, under the next label's name or its default one.
  auto here = symbols_at(r->values[kAddress].integer);
  if (!here) return std::unexpected(here.error());
  const Record* next = nullptr;
  for (const Record& s : *here) {
    if (!is_primary(s)) {
      next = &s;
      break;
    }
  }
  if (next == nullptr) {
    if (source_of(*r) == default_source_) return false;
    if (auto done = set_name_and_parent(std::move(*r), "", kGlobalNamespace, default_source_, true); !done) return std::unexpected(done.error());
    return true;
  }
  const std::string name = symbol_name(*next);
  const std::int64_t parent = next->values[kParent].integer;
  const int source = source_of(*next);
  if (auto done = delete_symbol(*next); !done) return done;
  if (auto done = set_name_and_parent(std::move(*r), name, parent, source, true); !done) return std::unexpected(done.error());
  return true;
}

Result<std::int64_t> Editor::create_namespace(std::int64_t parent, std::string_view name, int source) {
  if (auto r = check_name(name); !r) return std::unexpected(r.error());
  auto clash = find_namespace(parent, name, false);  // a function may share its name
  if (!clash) return std::unexpected(clash.error());
  if (clash->has_value()) return fail(Errc::InvalidArgument, "a namespace named " + std::string(name) + " already exists there");
  auto created = new_symbol(name, parent, kNoAddress, namespace_type_, false, source);
  if (!created) return std::unexpected(created.error());
  if (auto r = add_label_history(kNoAddress, kHistoryAdd, name); !r) return std::unexpected(r.error());
  return created->key.integer;
}

Result<std::int64_t> Editor::create_class(std::int64_t parent, std::string_view name, int source) {
  if (auto r = check_name(name); !r) return std::unexpected(r.error());
  auto clash = find_namespace(parent, name, false);
  if (!clash) return std::unexpected(clash.error());
  if (clash->has_value()) return fail(Errc::InvalidArgument, "a namespace named " + std::string(name) + " already exists there");
  auto created = new_symbol(name, parent, kNoAddress, class_type_, false, source);
  if (!created) return std::unexpected(created.error());
  if (auto r = add_label_history(kNoAddress, kHistoryAdd, name); !r) return std::unexpected(r.error());
  return created->key.integer;
}

Result<bool> Editor::is_class(std::int64_t id) {
  auto found = symbol(id);
  if (!found) return std::unexpected(found.error());
  return static_cast<int>(found->values[kType].integer) == class_type_;
}

Result<std::int64_t> Editor::convert_to_class(std::int64_t id) {
  auto found = symbol(id);
  if (!found) return std::unexpected(found.error());
  if (static_cast<int>(found->values[kType].integer) == class_type_) return id;
  const std::string name = symbol_name(*found);
  const std::string temporary = "_temp_" + std::to_string(id);
  auto made = new_symbol(temporary, found->values[kParent].integer, kNoAddress, class_type_, false, source_of(*found));
  if (!made) return std::unexpected(made.error());
  if (auto r = add_label_history(kNoAddress, kHistoryAdd, temporary); !r) return std::unexpected(r.error());
  auto children = writer_->keys_where(kSymbols, static_cast<int>(kParent), found->key);
  if (!children) return std::unexpected(children.error());
  for (const Value& child : *children) {
    auto c = symbol(child.integer);
    if (!c) return std::unexpected(c.error());
    c->values[kParent] = made->key;
    if (auto r = write_symbol(*c); !r) return std::unexpected(r.error());
  }
  auto removed = writer_->erase(kSymbols, found->key);
  if (!removed) return std::unexpected(removed.error());
  if (auto r = set_name_and_parent(*made, name, made->values[kParent].integer, analysis_source_, false); !r) return std::unexpected(r.error());
  return made->key.integer;
}

Result<std::optional<std::string>> Editor::comment(Address address, CommentKind kind) {
  auto key = program_->address_map().key_of(address);
  if (!key) return std::optional<std::string>{};
  auto existing = writer_->get(kComments, long_value(*key));
  if (!existing) return std::unexpected(existing.error());
  if (!existing->has_value()) return std::optional<std::string>{};
  const Value& v = (**existing).values[static_cast<std::size_t>(kind)];
  if (v.null) return std::optional<std::string>{};
  return std::optional<std::string>{v.bytes};
}

Result<std::optional<std::string>> Editor::unit_comment(Address address, CommentKind kind, const listing::ListingModel& model) {
  Address at = address;
  if (const auto unit = model.defined_unit(address)) at = unit->instruction || unit->first == address ? unit->first : model.primitive_at(address).value_or(unit->first);
  auto stored = comment(at, kind);
  if (!stored || stored->has_value() || kind != CommentKind::Eol) return stored;
  return model.component_comment_at(address);
}

Result<void> Editor::set_comment(Address address, CommentKind kind, std::optional<std::string> text) {
  auto key = address_key(address);
  if (!key) return std::unexpected(key.error());
  const auto column = static_cast<std::size_t>(kind);
  auto existing = writer_->get(kComments, long_value(*key));
  if (!existing) return std::unexpected(existing.error());
  std::string old_text;
  if (!existing->has_value()) {
    if (!text) return {};
    Record r;
    r.key = long_value(*key);
    for (int i = 0; i < 5; ++i) r.values.push_back(null_of(FieldKind::String));
    r.values[column] = string_value(*text);
    if (auto w = writer_->put(kComments, r); !w) return w;
  } else {
    Record r = std::move(**existing);
    if (!r.values[column].null) old_text = r.values[column].bytes;
    r.values[column] = text ? string_value(*text) : null_of(FieldKind::String);
    const bool any = std::ranges::any_of(r.values, [](const Value& v) { return !v.null; });
    if (any) {
      if (auto w = writer_->put(kComments, r); !w) return w;
    } else {
      auto gone = writer_->erase(kComments, r.key);
      if (!gone) return std::unexpected(gone.error());
    }
  }
  // CommentHistoryAdapterV0: an entry for each difference, from the new text back to the old.
  const std::int64_t date = now_ms();
  for (const detail::CommentDiff& d : detail::line_diffs(text.value_or(""), old_text)) {
    auto next = writer_->next_key(kCommentHistory);
    if (!next) return std::unexpected(next.error());
    Record h;
    h.key = long_value(*next);
    h.values.push_back(long_value(*key));
    Value type;
    type.kind = FieldKind::Byte;
    type.integer = static_cast<int>(kind);
    h.values.push_back(type);
    Value pos1;
    pos1.kind = FieldKind::Int;
    pos1.integer = d.start;
    h.values.push_back(pos1);
    Value pos2 = pos1;
    pos2.integer = d.end;
    h.values.push_back(pos2);
    h.values.push_back(d.has_text ? string_value(d.text) : null_of(FieldKind::String));
    h.values.push_back(string_value(user_name()));
    h.values.push_back(long_value(date));
    if (auto w = writer_->put(kCommentHistory, h); !w) return w;
  }
  return {};
}

Result<int> Editor::bookmark_type_id(std::string_view type, bool create) {
  std::vector<std::int64_t> ids;
  std::optional<int> found;
  auto scanned = writer_->scan(kBookmarkTypes, [&](const Record& r) {
    ids.push_back(r.key.integer);
    if (r.values[0].bytes == type) found = static_cast<int>(r.key.integer);
    return true;
  });
  if (!scanned) return std::unexpected(scanned.error());
  if (found) return *found;
  if (!create) return -1;
  int id = 0;
  for (std::int64_t used : ids) {
    if (used != id) break;
    ++id;
  }
  Record r;
  r.key = long_value(id);
  r.values.push_back(string_value(type));
  if (auto w = writer_->put(kBookmarkTypes, r); !w) return std::unexpected(w.error());
  db::Schema schema;
  schema.version = 3;
  schema.key_name = "ID";
  schema.key = *db::FieldType::decode(static_cast<std::uint8_t>(FieldKind::Long));
  const auto column = [](std::string name, FieldKind kind) {
    return db::Column{.name = std::move(name), .type = *db::FieldType::decode(static_cast<std::uint8_t>(kind)), .sparse = false};
  };
  schema.columns = {column("Address", FieldKind::Long), column("Category", FieldKind::String), column("Comment", FieldKind::String)};
  const std::string table = "Bookmarks" + std::to_string(id);
  if (writer_->find_table(table) == nullptr) {
    if (auto w = writer_->create_table(table, schema, {kBookmarkAddress, kBookmarkCategory}); !w) return std::unexpected(w.error());
  }
  return id;
}

Result<void> Editor::set_bookmark(Address address, std::string_view type, std::string_view category, std::string_view comment) {
  auto id = bookmark_type_id(type, true);
  if (!id) return std::unexpected(id.error());
  const std::string table = "Bookmarks" + std::to_string(*id);
  auto key = address_key(address);
  if (!key) return std::unexpected(key.error());
  auto here = writer_->keys_where(table, kBookmarkAddress, long_value(*key));
  if (!here) return std::unexpected(here.error());
  for (const Value& bookmark : *here) {
    auto r = writer_->get(table, bookmark);
    if (!r) return std::unexpected(r.error());
    if (r->has_value() && (**r).values[kBookmarkCategory].bytes == category) {
      (**r).values[kBookmarkComment] = string_value(comment);
      return writer_->put(table, **r);
    }
  }
  auto next = writer_->next_key(table);
  if (!next) return std::unexpected(next.error());
  Record r;
  r.key = long_value((static_cast<std::int64_t>(*id) << kBookmarkTypeOffset) | (*next + 1));
  r.values.push_back(long_value(*key));
  r.values.push_back(string_value(category));
  r.values.push_back(string_value(comment));
  return writer_->put(table, r);
}

Result<std::optional<std::string>> Editor::bookmark_comment(Address address, std::string_view type, std::string_view category) {
  auto id = bookmark_type_id(type, false);
  if (!id) return std::unexpected(id.error());
  if (*id < 0) return std::optional<std::string>{};
  const std::string table = "Bookmarks" + std::to_string(*id);
  if (writer_->find_table(table) == nullptr) return std::optional<std::string>{};
  auto key = program_->address_map().key_of(address);
  if (!key) return std::optional<std::string>{};
  auto here = writer_->keys_where(table, kBookmarkAddress, long_value(*key));
  if (!here) return std::unexpected(here.error());
  for (const Value& bookmark : *here) {
    auto r = writer_->get(table, bookmark);
    if (!r) return std::unexpected(r.error());
    if (r->has_value() && (**r).values[kBookmarkCategory].bytes == category) return std::optional<std::string>{(**r).values[kBookmarkComment].bytes};
  }
  return std::optional<std::string>{};
}

Result<bool> Editor::remove_bookmark(Address address, std::string_view type, std::string_view category) {
  auto id = bookmark_type_id(type, false);
  if (!id) return std::unexpected(id.error());
  if (*id < 0) return false;
  const std::string table = "Bookmarks" + std::to_string(*id);
  if (writer_->find_table(table) == nullptr) return false;
  auto key = program_->address_map().key_of(address);
  if (!key) return false;
  auto here = writer_->keys_where(table, kBookmarkAddress, long_value(*key));
  if (!here) return std::unexpected(here.error());
  for (const Value& bookmark : *here) {
    auto r = writer_->get(table, bookmark);
    if (!r) return std::unexpected(r.error());
    if (!r->has_value() || (**r).values[kBookmarkCategory].bytes != category) continue;
    auto gone = writer_->erase(table, bookmark);
    if (!gone) return std::unexpected(gone.error());
    if (writer_->find_table(table)->record_count == 0) {
      // BookmarkDBManager.removeBookmarks: the last of a type takes the type with it.
      if (auto w = writer_->delete_table(table); !w) return std::unexpected(w.error());
      auto type_gone = writer_->erase(kBookmarkTypes, long_value(*id));
      if (!type_gone) return std::unexpected(type_gone.error());
    }
    return true;
  }
  return false;
}

}  // namespace geryon::edit
