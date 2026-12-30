// The applier: each item is one of the editor's ops, done as `geryon-cli edit`
// always did them, which edit-check holds against Ghidra.

#include "geryon/changeset/apply.hh"

#include "diff_apply.hh"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <format>
#include <memory>
#include <map>
#include <filesystem>
#include <cstdlib>
#include <thread>
#include <utility>

#include "geryon/analysis/commands.hh"
#include "geryon/analysis/table_search.hh"
#include "geryon/base/strings.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/decomp/high.hh"
#include "geryon/demangle/demangled.hh"
#include "geryon/diff/program_diff.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/db/database.hh"
#include "geryon/cparse/parse_job.hh"
#include "geryon/cparse/parser_profiles.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_view.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"
#include "geryon/copy/markup.hh"

namespace geryon::changeset {

namespace {

using program::Address;

/// What validate() has made sure of, read without ceremony.
struct Fields {
  const Item& item;
  [[nodiscard]] std::string s(std::string_view name) const { return item.text(name).value_or(std::string()); }
  [[nodiscard]] std::int64_t i(std::string_view name) const { return item.integer(name).value_or(0); }
  [[nodiscard]] int n(std::string_view name) const { return static_cast<int>(i(name)); }
  [[nodiscard]] std::uint64_t u(std::string_view name) const { return item.unsigned_integer(name).value_or(0); }
  [[nodiscard]] bool b(std::string_view name, bool fallback = false) const { return item.flag_or(name, fallback); }
};

/// create_data's `clear`: DataUtilities.ClearDataMode by its schema name.
edit::ClearData clear_data_mode(std::string_view mode) {
  return mode == "single"      ? edit::ClearData::Single
         : mode == "space"     ? edit::ClearData::Space
         : mode == "undefined" ? edit::ClearData::Undefined
         : mode == "default"   ? edit::ClearData::Default
                               : edit::ClearData::All;
}

/// The address an item is about, for what it expects.
const Value* subject(const Item& item) {
  for (std::string_view key : {"address", "entry", "from"}) {
    if (const Value* v = item.get(key)) return v;
  }
  return nullptr;
}

edit::CommentKind comment_kind(std::string_view name) {
  if (name == "EOL") return edit::CommentKind::Eol;
  if (name == "PRE") return edit::CommentKind::Pre;
  if (name == "POST") return edit::CommentKind::Post;
  if (name == "PLATE") return edit::CommentKind::Plate;
  return edit::CommentKind::Repeatable;
}

int source_of(const edit::Editor& e, Source s) {
  switch (s) {
    case Source::User:
      return e.user_source();
    case Source::Analysis:
      return e.analysis_source();
    case Source::Imported:
      return e.imported_source();
    case Source::Ai:
      return e.ai_source();
  }
  return e.user_source();
}

Result<std::int64_t> resolve_namespace(edit::Editor& e, const std::string& path) {
  std::int64_t at = 0;
  std::size_t from = 0;
  while (from < path.size()) {
    const std::size_t next = path.find("::", from);
    const std::string part = path.substr(from, next == std::string::npos ? next : next - from);
    auto found = e.find_namespace(at, part);
    if (!found) return std::unexpected(found.error());
    if (!found->has_value()) return fail(Errc::NotFound, "no namespace " + path);
    at = **found;
    from = next == std::string::npos ? path.size() : next + 2;
  }
  return at;
}

/// The symbols of a decompile in a repeatable order, what `pick` chooses from.
std::vector<const decomp::HighSymbol*> sorted_symbols(const decomp::DecodedFunction& high) {
  std::vector<const decomp::HighSymbol*> out;
  for (const decomp::HighSymbol& s : high.locals.symbols) {
    if (s.category <= 0) out.push_back(&s);
  }
  std::ranges::stable_sort(out, {}, [](const decomp::HighSymbol* s) { return s->name; });
  return out;
}

/// A data type archive a type_from_archive item opened, read once.
struct OpenArchive {
  program::DataTypeManager types;
  std::map<std::int64_t, edit::DataTypePtr> made;
  ~OpenArchive() { edit::release_archive_types(made); }
};
/// The type managers items take types from: the host's (ApplyOptions::type_sources), else .gdt
/// files opened once.
struct ArchiveCache {
  std::map<std::string, std::unique_ptr<OpenArchive>> files;
  std::function<const program::DataTypeManager*(const std::string&)> host;
  std::function<listing::ListingModel*(const std::string&)> programs;
  const listing::ListingModel* self = nullptr;  ///< the program applied to, as its model has it
  std::function<std::optional<LanguageInfo>(const std::string&)> language_info;
  std::map<std::string, std::map<std::int64_t, edit::DataTypePtr>> host_made;
  ArchiveCache() = default;
  ArchiveCache(const ArchiveCache&) = delete;
  ArchiveCache& operator=(const ArchiveCache&) = delete;
  ~ArchiveCache() {
    for (auto& [name, made] : host_made) edit::release_archive_types(made);
  }
};

/// How an apply is going: which steps join the first, and the model kept up to date.
class Session {
 public:
  Session(Target& target, const ApplyOptions& options, std::string name) : t_(target), options_(options), name_(std::move(name)) {
    archives.host = options.type_sources;
    archives.programs = options.program_sources;
    archives.language_info = options.language_info;
  }

  [[nodiscard]] edit::Editor& editor() { return t_.editor; }
  [[nodiscard]] const program::Program& program() const { return t_.program; }
  [[nodiscard]] listing::ListingModel* model() const { return t_.model; }
  [[nodiscard]] bool committed() const { return committed_; }
  [[nodiscard]] bool rebased() const { return rebased_; }

  /// One step of the editor's, joined to the set's when it's one step. `joined` joins it to the
  /// step before whatever the mode: an item's own steps after its first.
  Result<void> step(const std::string& kind, const std::function<Result<void>()>& body, bool joined = false) {
    const bool one = options_.steps == ApplyOptions::Steps::One;
    const std::uint64_t before = t_.editor.commits();
    if (t_.step) {
      // The owner's step: it joins its steps and keeps the model as it does its own.
      if (auto r = t_.step(one ? name_ : kind, body); !r) return r;
      if (t_.editor.commits() != before) committed_ = true;
      collect();
      return {};
    }
    if (auto r = t_.editor.step(one ? name_ : kind, body, (one || joined) && committed_); !r) return r;
    // A step that changed nothing made no step of undo: the next isn't to join the one before.
    if (t_.editor.commits() != before) committed_ = true;
    if (t_.model != nullptr) t_.model->apply(t_.editor.changes());
    collect();
    return {};
  }

  /// With collect_changes, what the item being applied has changed so far.
  db::Changes item_changes;

  /// An item that took steps of its own and then failed: with a step each, they're undone, as a
  /// failed step is (with one step for the set, the set's failure undoes everything).
  Result<void> abandon_steps(std::uint64_t commits_before) {
    if (options_.steps == ApplyOptions::Steps::One || t_.editor.commits() == commits_before) return {};
    return history(true);
  }

  /// After a new image base: every address has moved.
  Result<void> reopen() {
    if (!t_.reopen_model) return {};
    auto opened = t_.reopen_model();
    if (!opened) return std::unexpected(opened.error());
    t_.model = *opened;
    rebased_ = true;
    return {};
  }

  Result<void> history(bool undo) {
    auto r = undo ? t_.editor.undo() : t_.editor.redo();
    if (!r) return std::unexpected(r.error());
    if (t_.model != nullptr) t_.model->apply(t_.editor.changes());
    collect();
    return {};
  }

 private:
  void collect() {
    if (!options_.collect_changes) return;
    item_changes.merge(t_.editor.changes());
  }

  Target& t_;
  const ApplyOptions& options_;
  std::string name_;
  bool committed_ = false;
  bool rebased_ = false;

 public:
  /// The ids of the file bytes this set's file_bytes items made, in order.
  std::vector<std::int64_t> file_bytes;
  /// The data type archives type_from_archive items opened, by path, read once.
  ArchiveCache archives;
  /// What the item being applied made, for Applier.
  Value result;
};

void say(const Target& t, std::string message) {
  if (t.log) t.log(std::move(message));
}

/// An address as a spec file writes one (XmlProgramUtilities.parseAddress).
std::optional<program::Address> spec_address(const program::Program& p, std::string_view text) { return p.addresses().parse(text); }

/// XmlUtilities.parseInt: decimal, or hex after 0x.
std::optional<std::int64_t> spec_int(std::string_view text) {
  int base = 10;
  if (text.starts_with("0x") || text.starts_with("0X")) {
    text.remove_prefix(2);
    base = 16;
  }
  std::int64_t v = 0;
  const auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), v, base);
  if (text.empty() || err != std::errc{} || end != text.data() + text.size()) return std::nullopt;
  return v;
}

bool spec_boolean(const std::optional<std::string>& text) { return text && (*text == "true" || *text == "yes" || *text == "y"); }

/// AbstractProgramLoader.createDefaultMemoryBlocks: each block the processor defines, with what
/// goes wrong logged as Java logs it.
Result<void> language_blocks(Session& s, Target& t) {
  edit::Editor& e = s.editor();
  const program::Program& p = s.program();
  auto pspec = lang::read_processor_spec(p.language().processor_spec);
  if (!pspec) return std::unexpected(pspec.error());
  for (const lang::ProcessorSpecInfo::MemoryBlockSpec& b : pspec->default_memory_blocks) {
    const std::string mode = to_lower(b.mode.value_or("rw"));
    const auto length = spec_int(b.length);
    std::string described = b.name + ":" + (spec_boolean(b.overlay) ? "overlay" : "") + " start_address=" + b.start_address;
    if (spec_boolean(b.initialized)) {
      described += ", initialized ";
    } else if (b.bit_mapped_address) {
      described += ", bit_mapped_address=" + *b.bit_mapped_address;
    } else if (b.byte_mapped_address) {
      described += ", byte_mapped_address=" + *b.byte_mapped_address;
    } else {
      described += ", uninitialized";
    }
    described += ", length=0x" + (length ? std::format("{:x}", *length) : b.length);
    const auto start = spec_address(p, b.start_address);
    if (!start || !length || *length <= 0) {
      say(t, "Failed to add language defined memory block due to invalid address: " + described);
      say(t, " >> Processor specification error (pspec): Invalid block address in memory block definition: " + b.start_address);
      continue;
    }
    std::optional<program::Address> mapped;
    if (b.bit_mapped_address || b.byte_mapped_address) {
      std::string text = b.bit_mapped_address.value_or(b.byte_mapped_address.value_or(""));
      if (const std::size_t slash = text.find('/'); slash != std::string::npos) {
        if (text.substr(slash + 1) != "1:1") return fail(Errc::Unsupported, "byte mapping schemes other than 1:1 aren't done (" + b.name + ")");
        text.resize(slash);
      }
      mapped = spec_address(p, text);
      if (!mapped) {
        say(t, "Failed to add language defined memory block due to invalid address: " + described);
        continue;
      }
    }
    const auto u_length = static_cast<std::uint64_t>(*length);
    if (start->space->max_offset() - start->offset < u_length - 1) {
      say(t, "Failed to add language defined memory block due to address error " + described);
      continue;
    }
    bool conflict = false;
    for (const program::MemoryBlock& existing : p.blocks()) {
      if (existing.start.space == start->space && existing.start.offset <= start->offset + u_length - 1 && start->offset <= existing.end().offset) {
        conflict = !spec_boolean(b.overlay);
      }
    }
    if (conflict) {
      say(t, "Failed to add language defined memory block due to conflict: " + described);
      continue;
    }
    int flags = (mode.find('r') != std::string::npos ? 4 : 0) | (mode.find('w') != std::string::npos ? 2 : 0) |
                (mode.find('x') != std::string::npos ? 1 : 0) | (mode.find('v') != std::string::npos ? 8 : 0);
    if (auto r = s.step("language_blocks", [&]() -> Result<void> {
          if (mapped) {
            if (auto m = e.create_mapped_block(b.name, *start, u_length, *mapped, b.bit_mapped_address.has_value(), spec_boolean(b.overlay)); !m) return m;
          } else if (auto m = e.create_block(b.name, *start, u_length, spec_boolean(b.initialized) ? std::optional<std::uint8_t>(0) : std::nullopt,
                                             spec_boolean(b.overlay));
                     !m) {
            return m;
          }
          return {};
        });
        !r) {
      return r;
    }
    // The block shows once its step is done.
    if (auto r = s.step("language_blocks", [&]() { return e.set_block(b.name, std::nullopt, std::nullopt, static_cast<std::uint8_t>(flags)); }); !r) {
      return r;
    }
  }
  return {};
}

Result<void> need_model(const Session& s) {
  if (s.model() == nullptr) return fail(Errc::InvalidArgument, "this op needs the program's listing model");
  return {};
}

/// A type_define item's definition (also create_data's `define`).
/// A type as the type ops write it. A path names one the manager holds, as getDataType(path) finds
/// it (a built-in it doesn't hold isn't there), with any pointers and arrays of it after; a bare
/// name is read as DataTypeParser reads it, built-ins and all.
Result<edit::TypeSpec> type_text(edit::Editor& e, const std::string& text) {
  auto parsed = e.parse_type(text);
  if (!parsed) return parsed;
  std::string_view base = text;
  while (!base.empty() && (base.front() == ' ' || base.front() == '\t')) base.remove_prefix(1);
  if (!base.starts_with('/')) return parsed;
  while (!base.empty()) {
    const char last = base.back();
    if (last == '*' || last == ' ' || last == '\t') {
      base.remove_suffix(1);
    } else if (last == ']') {
      const std::size_t open = base.rfind('[');
      if (open == std::string_view::npos) break;
      base = base.substr(0, open);
    } else if (std::isdigit(static_cast<unsigned char>(last)) != 0) {
      // A pointer's size ("*32").
      const std::size_t star = base.find_last_not_of("0123456789");
      if (star == std::string_view::npos || base[star] != '*') break;
      base = base.substr(0, star);
    } else {
      break;
    }
  }
  auto named = e.parse_type(std::string(base));
  if (!named) return std::unexpected(named.error());
  if (named->kind != edit::TypeSpec::Kind::Stored) return fail(Errc::NotFound, "no data type called " + text);
  return parsed;
}

/// A member's type: one a `with` definition of the same step made (as an id, since the program
/// doesn't list it yet), or an array of one, else the text as written.
Result<edit::TypeSpec> member_type(edit::Editor& e, const std::string& text, const std::map<std::string, std::int64_t>* defined) {
  if (defined != nullptr) {
    for (const auto& [path, id] : *defined) {
      if (!text.starts_with(path)) continue;
      std::string_view rest = std::string_view(text).substr(path.size());
      if (!rest.empty() && rest.front() != '[') continue;
      std::vector<int> counts;
      while (!rest.empty() && rest.front() == '[') {
        const std::size_t close = rest.find(']');
        if (close == std::string_view::npos) return fail(Errc::InvalidArgument, "that isn't an array size");
        counts.push_back(std::stoi(std::string(rest.substr(1, close - 1))));
        rest.remove_prefix(close + 1);
      }
      if (!rest.empty()) continue;
      edit::TypeSpec out = edit::TypeSpec::stored(id);
      for (auto count = counts.rbegin(); count != counts.rend(); ++count) out = edit::TypeSpec::array(std::move(out), *count);
      return out;
    }
  }
  return type_text(e, text);
}

Result<edit::TypeDefinition> type_definition(edit::Editor& e, const Item& item, const std::map<std::string, std::int64_t>* defined = nullptr) {
  const Fields f{item};
  edit::TypeDefinition def;
  const std::string what = f.s("kind");
  using What = edit::DefinedType::What;
  def.what = what == "struct" ? What::Structure : what == "union" ? What::Union : what == "enum" ? What::Enum : what == "function" ? What::Function : What::Typedef;
  // A path from the root: its categories, then the name.
  const std::string path = f.s("path");
  std::size_t at = 0;
  for (std::size_t slash; (slash = path.find('/', at)) != std::string::npos; at = slash + 1) {
    if (slash > at) def.category.push_back(path.substr(at, slash - at));
  }
  def.name = path.substr(at);
  if (item.has("description")) def.description = f.s("description");
  if (item.has("length")) def.length = f.n("length");
  const auto text_of = [](const Value::Object& o, std::string_view key) {
    const Value* v = find_member(o, key);
    return v != nullptr && v->as_text() != nullptr ? *v->as_text() : std::string();
  };
  const auto int_of = [](const Value::Object& o, std::string_view key) -> std::optional<std::int64_t> {
    const Value* v = find_member(o, key);
    if (v == nullptr) return std::nullopt;
    if (auto i = v->as_int()) return *i;
    if (auto u = v->as_uint()) return static_cast<std::int64_t>(*u);
    return std::nullopt;
  };
  if (const Value* list = item.get("members"); list != nullptr && list->as_list() != nullptr) {
    for (const Value& v : *list->as_list()) {
      const Value::Object member = v.as_object() != nullptr ? *v.as_object() : Value::Object{};
      auto type = member_type(e, text_of(member, "type"), defined);
      if (!type) return std::unexpected(type.error());
      edit::TypeMember m;
      m.type = *type;
      m.name = text_of(member, "name");
      m.comment = text_of(member, "comment");
      m.length = static_cast<int>(int_of(member, "length").value_or(0));
      if (const auto offset = int_of(member, "offset")) m.offset = static_cast<int>(*offset);
      if (const auto bits = int_of(member, "bits")) m.bits = static_cast<int>(*bits);
      def.members.push_back(std::move(m));
    }
  }
  if (const Value* list = item.get("values"); list != nullptr && list->as_list() != nullptr) {
    for (const Value& v : *list->as_list()) {
      const Value::Object value = v.as_object() != nullptr ? *v.as_object() : Value::Object{};
      def.values.push_back({text_of(value, "name"), int_of(value, "value").value_or(0), text_of(value, "comment")});
    }
  }
  if (item.has("type")) {
    auto type = type_text(e, f.s("type"));
    if (!type) return std::unexpected(type.error());
    def.target = *type;
  }
  def.auto_named = item.has("auto_named") && f.b("auto_named");
  if (item.has("pointer_type")) def.pointer_type = static_cast<int>(f.i("pointer_type"));
  if (item.has("offset_mask")) def.offset_mask = f.i("offset_mask");
  if (item.has("component_offset")) def.component_offset = f.i("component_offset");
  if (item.has("packing")) def.packing = static_cast<int>(f.i("packing"));
  return def;
}

/// The ops that are about types alone, which an archive takes as a program does.
bool about_types(std::string_view kind) {
  static constexpr std::string_view kTypeOps[] = {"type_define",      "type_resolve",     "type_from_archive", "type_member_replace", "type_member_add",
                                                  "type_function_return", "type_function_argument", "type_function_signature", "type_rename", "type_move", "type_description",
                                                  "category_create", "category_rename", "category_move", "type_delete", "category_delete",
                                                  "type_replace", "type_merge", "type_member_insert", "type_member_delete", "type_member_clear", "type_copy", "category_copy",
                                                  "type_bitfield_insert", "type_packing", "type_alignment", "type_length", "type_enum_add", "type_member_edit", "type_member_fit", "type_edit", "type_update", "type_sync_times", "type_disassociate", "type_sync_mark", "type_associate", "type_commit", "archive_mark_synchronized", "archive_sync_clean", "archive_refresh_sync", "archive_remove_source", "archive_source_name",
                                                  "type_enum_remove", "type_setting", "type_replace_definition", "type_parse",
                                                  "function_capture", "archive_architecture"};
  return std::ranges::find(kTypeOps, kind) != std::end(kTypeOps);
}

/// new CategoryPath(path): from the root, "\\/" a slash within a name.
Result<std::vector<std::string>> category_path(const std::string& path) {
  if (!path.starts_with("/")) return fail(Errc::InvalidArgument, "Paths must start with /");
  if (path == "/") return std::vector<std::string>{};
  if (path.ends_with("/") && !path.ends_with("\\/")) return fail(Errc::InvalidArgument, "Paths must not end with /");
  std::vector<std::string> out;
  std::string part;
  for (std::size_t i = 1; i < path.size(); ++i) {
    if (path[i] == '\\' && i + 1 < path.size() && path[i + 1] == '/') {
      part += '/';
      ++i;
    } else if (path[i] == '/') {
      if (part.empty()) return fail(Errc::InvalidArgument, "Paths must have non-empty elements");
      out.push_back(std::move(part));
      part.clear();
    } else {
      part += path[i];
    }
  }
  if (part.empty()) return fail(Errc::InvalidArgument, "Paths must have non-empty elements");
  out.push_back(std::move(part));
  return out;
}

/// type_parse's job: a profile's (by its file) and the lines given after it, one a line.
Result<cparse::ParseJob> parse_job(const Item& item) {
  const Fields f{item};
  cparse::ParseJob job;
  if (item.has("profile")) {
    auto profile = cparse::load_profile(f.s("profile"));
    if (!profile) return std::unexpected(profile.error());
    job.profile = std::move(*profile);
  }
  const auto lines = [&](std::string_view name) {
    std::vector<std::string> out;
    if (!item.has(name)) return out;
    const std::string text = f.s(name);
    for (std::size_t at = 0; at < text.size();) {
      const auto nl = text.find('\n', at);
      std::string line = text.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
      at = nl == std::string::npos ? text.size() : nl + 1;
      while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
      const auto first = line.find_first_not_of(" \t");
      if (first != std::string::npos) out.push_back(line.substr(first));
    }
    return out;
  };
  job.more_files = lines("files");
  job.more_include_paths = lines("includes");
  job.more_options = lines("options");
  for (const std::string& m : lines("maps")) {
    auto map = cparse::path_map(m);
    if (!map) return std::unexpected(map.error());
    job.maps.push_back(std::move(*map));
  }
  job.working_dir = item.has("cwd") ? std::filesystem::path(f.s("cwd")) : std::filesystem::current_path();
  // As the item says, else a shipped profile's Ghidra's and the user's headers the standards mode.
  const std::optional<std::filesystem::path> profile_file = item.has("profile") ? std::optional(std::filesystem::path(f.s("profile"))) : std::nullopt;
  job.mode = item.has("mode") ? cparse::mode_named(f.s("mode")).value_or(cparse::ParseMode::Ghidra) : cparse::profile_file_mode(profile_file);
  // The standards mode's settings, their defaults where not given.
  cparse::StandardSettings& st = job.standard;
  if (item.has("predefined")) st.predefined = f.s("predefined");
  if (item.has("sizes")) st.sizes = f.s("sizes");
  if (item.has("includes_case")) st.includes_case = f.s("includes_case");
  if (item.has("error_limit")) st.error_limit = f.n("error_limit");
  st.apply_with_errors = f.b("apply_with_errors", st.apply_with_errors);
  st.compiler_layouts = f.b("compiler_layouts", st.compiler_layouts);
  st.categories_by_header = f.b("categories", st.categories_by_header);
  st.functions_category = f.b("functions_category", st.functions_category);
  st.defines = f.b("defines", st.defines);
  st.name_function_objects = f.b("name_function_objects", st.name_function_objects);
  st.rename_typedef_enums = f.b("rename_typedef_enums", st.rename_typedef_enums);
  st.write_output = f.b("write_output", st.write_output);
  return job;
}

/// What a type_parse item gives: how it went, what it said, and what it made.
Value parse_summary(const cparse::ParseOutcome& o) {
  Value::Object made;
  for (const auto& [kind, n] : o.made) made.emplace_back(kind, Value::integer(static_cast<std::int64_t>(n)));
  Value::Object out{{"ok", Value::boolean(o.ok)},
                    {"preprocessed", Value::boolean(o.preprocessed)},
                    {"mode", Value::text(std::string(cparse::mode_name(o.mode)))},
                    {"made", Value::object(std::move(made))},
                    {"count", Value::integer(static_cast<std::int64_t>(o.count))},
                    {"cpp", Value::text(o.cpp_messages)},
                    {"c", Value::text(o.c_messages)}};
  if (o.thrown) out.emplace_back("thrown", Value::text(*o.thrown));
  if (o.mode == cparse::ParseMode::Standard) {
    const auto list = [](const std::vector<std::string>& items) {
      Value::List l;
      for (const std::string& s : items) l.push_back(Value::text(s));
      return Value::list(std::move(l));
    };
    out.emplace_back("errors", Value::integer(o.errors));
    out.emplace_back("warnings", Value::integer(o.warnings));
    out.emplace_back("skipped", Value::integer(o.skipped));
    out.emplace_back("applied", Value::boolean(o.applied));
    out.emplace_back("predefined", Value::text(o.predefined));
    out.emplace_back("laid_out", list(o.laid_out));
    out.emplace_back("differ", list(o.differ));
    out.emplace_back("problems", list(o.problems));
  }
  return Value::object(std::move(out));
}

/// Where a type comes from: the host's manager of that name, else the .gdt at that path, opened
/// once for the apply.
Result<std::pair<const program::DataTypeManager*, std::map<std::int64_t, edit::DataTypePtr>*>> type_source(ArchiveCache& archives, const compat::Profile& profile,
                                                                                                          const std::string& name) {
  if (archives.host) {
    if (const program::DataTypeManager* types = archives.host(name)) return std::pair{types, &archives.host_made[name]};
  }
  auto& open = archives.files[name];
  if (!open) {
    auto d = db::Database::open(name, {});
    if (!d) return std::unexpected(d.error());
    auto types = program::DataTypeManager::open_archive(**d, profile, std::filesystem::path(name).stem().string());
    if (!types) return std::unexpected(types.error());
    open = std::make_unique<OpenArchive>(OpenArchive{std::move(*types), {}});
  }
  return std::pair{static_cast<const program::DataTypeManager*>(&open->types), &open->made};
}

/// A type another manager holds (`from`, as type_source finds it), cloned into this one and
/// resolved, as DataPlugin's createData takes a type dropped from another archive.
Result<edit::TypeSpec> type_from(edit::Editor& e, ArchiveCache& archives, const std::string& from, const std::string& path) {
  auto source = type_source(archives, e.profile(), from);
  if (!source) return std::unexpected(source.error());
  const program::DataTypeRecord* t = source->first->listed_named(path);
  if (t == nullptr) return fail(Errc::NotFound, "no type " + path + " in " + from);
  auto type = edit::archive_type(*source->first, t->id, *source->second);
  if (!type) return std::unexpected(type.error());
  auto id = e.resolve(edit::cloned_type(*type), edit::ConflictHandler::Default);
  if (!id) return std::unexpected(id.error());
  return edit::TypeSpec::stored(*id);
}

/// A type op's work, inside the step its caller takes: a program's or an archive's. The type it
/// made comes back in `made`, whose path the caller reads once the step is in (a step doesn't
/// see what it made); a parse's outcome in `parsed`.
Result<void> type_op(edit::Editor& e, const Item& item, std::optional<std::int64_t>& made, ArchiveCache& archives,
                     std::optional<cparse::ParseOutcome>* parsed = nullptr);

/// The ops a type editor's copy takes (type_edit's edits): its members, layout, name, place,
/// description and settings, and types it makes or resolves.
bool edits_a_copy(std::string_view kind) {
  static constexpr std::string_view kOps[] = {"type_member_replace", "type_member_add", "type_member_insert", "type_member_delete", "type_member_clear",
                                              "type_member_edit", "type_member_fit", "type_bitfield_insert", "type_packing", "type_alignment",
                                              "type_length", "type_rename", "type_move", "type_description", "type_setting", "type_define",
                                              "type_resolve", "type_enum_add", "type_enum_remove"};
  return std::ranges::find(kOps, kind) != std::end(kOps);
}

Result<void> type_edit(edit::Editor& e, const Item& item, std::optional<std::int64_t>& made, ArchiveCache& archives) {
  // An editor's Apply: the edits made on a copy, as the editor made them, then applied back.
  std::unique_ptr<edit::TypeView> view;
  if (const Value* fresh = item.get("new"); fresh != nullptr && fresh->as_object() != nullptr) {
    const Value* k = find_member(*fresh->as_object(), "kind");
    const Value* p = find_member(*fresh->as_object(), "path");
    if (k == nullptr || k->as_text() == nullptr || p == nullptr || p->as_text() == nullptr) return fail(Errc::InvalidArgument, "type_edit's `new` needs a kind and a path");
    const std::string& path = *p->as_text();
    const std::size_t slash = path.rfind('/');
    if (slash == std::string::npos || slash + 1 == path.size()) return fail(Errc::InvalidArgument, "a new type's path is its category and its name");
    auto category = category_path(slash == 0 ? std::string("/") : path.substr(0, slash));
    if (!category) return std::unexpected(category.error());
    auto v = edit::TypeView::open_new(e, *k->as_text() == "union", *category, path.substr(slash + 1));
    if (!v) return std::unexpected(v.error());
    view = std::move(*v);
  } else {
    if (!item.has("type")) return fail(Errc::InvalidArgument, "type_edit takes a `type` or a `new` one");
    auto owner = type_text(e, Fields{item}.s("type"));
    if (!owner) return std::unexpected(owner.error());
    if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id == 0) return fail(Errc::NotFound, "no stored data type " + Fields{item}.s("type"));
    auto v = edit::TypeView::open(e, owner->id);
    if (!v) return std::unexpected(v.error());
    view = std::move(*v);
  }
  edit::Editor& copy = view->editor();
  // Each edit a step of the copy's own, as the editor makes each action one (so each sees the names
  // and layout the one before left, as the copy's records have them).
  if (const Value* list = item.get("edits"); list != nullptr && list->as_list() != nullptr) {
    std::size_t at = 0;
    for (const Value& v : *list->as_list()) {
      ++at;
      if (v.as_object() == nullptr) return fail(Errc::InvalidArgument, "an edit isn't an item");
      Item sub;
      for (const auto& [name, value] : *v.as_object()) {
        if (name == "op" && value.as_text() != nullptr) {
          sub.op = *value.as_text();
        } else {
          sub.fields.emplace_back(name, value);
        }
      }
      if (!edits_a_copy(sub.op)) return fail(Errc::InvalidArgument, "edit " + std::to_string(at) + ": a type editor's copy doesn't take " + sub.op);
      auto done = copy.step(sub.op, [&]() -> Result<void> {
        std::optional<std::int64_t> sub_made;
        ArchiveCache sub_archives;
        sub_archives.host = archives.host;
        return type_op(copy, sub, sub_made, sub_archives);
      });
      if (!done) return fail(done.error().code, "edit " + std::to_string(at) + " (" + sub.op + "): " + done.error().message);
    }
  }
  auto applied = view->apply();
  if (!applied) return std::unexpected(applied.error());
  made = *applied;
  return {};
}

/// Whether a type's getSettingsDefinitions has a setting of that storage key.
bool offers_setting(const program::DataTypeManager& types, std::int64_t type, std::string_view key) {
  const auto defs = program::settings_definitions(types, type);
  return std::ranges::any_of(defs, [&](const program::SettingDefinition& d) { return d.key == key; });
}

/// DTMEditFunctionSignatureDialog.applyChanges: the dialog's parsed definition applied.
Result<void> function_signature(edit::Editor& e, const Item& item, std::optional<std::int64_t>& made) {
  const Fields f{item};
  const std::string name = f.s("name");
  auto returned = type_text(e, f.s("return"));
  if (!returned) return std::unexpected(returned.error());
  // The arguments as ParameterDefinitionImpl holds them, "" the name of one without.
  std::vector<edit::Editor::DefinitionArgument> args;
  if (const Value* list = item.get("params"); list != nullptr && list->as_list() != nullptr) {
    for (const Value& v : *list->as_list()) {
      const Value::Object o = v.as_object() != nullptr ? *v.as_object() : Value::Object{};
      const Value* type = find_member(o, "type");
      const Value* named = find_member(o, "name");
      auto t = type_text(e, type != nullptr && type->as_text() != nullptr ? *type->as_text() : std::string());
      if (!t) return std::unexpected(t.error());
      // new ParameterDefinitionImpl checks its type as the parsed definition is made, before
      // anything is applied: void isn't one.
      if (auto checked = e.checked_variable_type(*t, false); !checked) return std::unexpected(checked.error());
      args.push_back({*t, named != nullptr && named->as_text() != nullptr ? *named->as_text() : std::string(), std::nullopt});
    }
  }
  const bool varargs = item.has("varargs") && f.b("varargs");
  const bool noreturn = item.has("noreturn") && f.b("noreturn");
  // getCallingConvention: trimmed, none or "unknown" for none; setCallingConvention on the parsed
  // definition refuses a name the manager doesn't know before anything changes.
  std::string convention = item.has("convention") ? f.s("convention") : std::string();
  convention.erase(0, convention.find_first_not_of(" \t\n\r\f\v"));
  convention.erase(convention.find_last_not_of(" \t\n\r\f\v") + 1);
  if (convention.empty()) convention = "unknown";
  if (convention != "unknown" && convention != "default" && !edit::Editor::generic_calling_convention(convention)) {
    auto known = e.knows_calling_convention(convention);
    if (!known) return std::unexpected(known.error());
    if (!*known) return fail(Errc::InvalidArgument, "Unknown calling convention specified: " + convention);
  }
  if (!item.has("type")) {
    // A new one: addDataType with REPLACE_HANDLER in the category, named as the signature says.
    auto category = category_path(item.has("category") ? f.s("category") : std::string("/"));
    if (!category) return std::unexpected(category.error());
    edit::DefinedType d;
    d.what = edit::DefinedType::What::Function;
    d.category = *category;
    d.name = name;
    d.target = *returned;
    for (const auto& a : args) {
      d.parameters.push_back(a.type);
      d.signature.names.push_back(a.name);
    }
    d.signature.varargs = varargs;
    d.signature.noreturn = noreturn;
    d.signature.convention = convention;
    // setSourceArchive(getLocalSourceArchive()) first: one of its name there makes it a .conflict.
    auto id = e.resolve_local_type(edit::TypeSpec::of(std::move(d)), edit::ConflictHandler::Replace);
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  }
  auto owner = type_text(e, f.s("type"));
  if (!owner) return std::unexpected(owner.error());
  if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id == 0 || program::type_kind(owner->id) != program::TypeKind::FunctionDef) {
    return fail(Errc::NotFound, "no function definition " + f.s("type"));
  }
  const std::int64_t id = owner->id;
  made = id;
  // setName first: a name it can't take is caught and logged, and nothing else changes.
  if (e.types().name(id) != name) {
    if (auto r = e.set_type_name(id, name); !r) return {};
  }
  if (auto r = e.set_definition_arguments(id, args); !r) return r;
  if (auto r = e.set_definition_convention(id, convention); !r) return r;
  if (auto r = e.set_definition_return(id, *returned); !r) return r;
  if (auto r = e.set_definition_varargs(id, varargs); !r) return r;
  return e.set_definition_noreturn(id, noreturn);
}

Result<void> type_op(edit::Editor& e, const Item& item, std::optional<std::int64_t>& made, ArchiveCache& archives,
                     std::optional<cparse::ParseOutcome>* parsed) {
  const Fields f{item};
  const std::string& kind = item.op;
  if (kind == "type_parse") {
    // Parse C Source, the target what the item's applied to; named as dtMgr.getName() is.
    auto job = parse_job(item);
    if (!job) return std::unexpected(job.error());
    auto outcome = cparse::parse_in_step(e, *job, e.manager_name());
    if (!outcome) return std::unexpected(outcome.error());
    if (parsed != nullptr) *parsed = std::move(*outcome);
    return {};
  }
  if (kind == "type_edit") return type_edit(e, item, made, archives);
  if (kind == "type_function_signature") return function_signature(e, item, made);
  // Where a type comes from: the host's manager of that name, else the .gdt at that path.
  const auto source = [&](const std::string& name) { return type_source(archives, e.profile(), name); };
  const auto handler_of = [&] {
    const std::string named = item.has("handler") ? f.s("handler") : "default";
    return named == "replace"         ? edit::ConflictHandler::Replace
           : named == "keep"          ? edit::ConflictHandler::Keep
           : named == "replace_empty" ? edit::ConflictHandler::ReplaceEmptyStructs
           : named == "dwarf"         ? edit::ConflictHandler::Dwarf
                                      : edit::ConflictHandler::Default;
  };
  if (kind == "type_from_archive") {
    const std::string path = f.s("archive");
    auto from = source(path);
    if (!from) return std::unexpected(from.error());
    const program::DataTypeRecord* t = from->first->listed_named(f.s("type"));
    if (t == nullptr) return fail(Errc::NotFound, "no type " + f.s("type") + " in " + path);
    auto type = edit::archive_type(*from->first, t->id, *from->second);
    if (!type) return std::unexpected(type.error());
    auto id = e.resolve(*type, handler_of());
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  }
  if (kind == "archive_architecture") {
    // The Data Types panel's Set Architecture and Clear Architecture (StandAloneDataTypeManager).
    if (!e.is_archive()) return fail(Errc::Unsupported, "only an archive's architecture is set; a program's is its language's");
    if (!item.has("language") && !item.has("compiler")) return e.set_archive_architecture(std::nullopt);
    if (!item.has("language") || !item.has("compiler")) return fail(Errc::InvalidArgument, "an architecture is a language and a compiler spec");
    const std::string language = f.s("language");
    const auto info = [&](const std::string& id) { return archives.language_info ? archives.language_info(id) : std::optional<LanguageInfo>{}; };
    const std::optional<LanguageInfo> wanted = info(language);
    std::string version = item.has("version") ? f.s("version") : wanted ? wanted->version : std::string();
    if (version.empty()) return fail(Errc::NotFound, "no language " + language + " to take the version of; give `version`");
    const bool clear = item.has("update") && f.s("update") == "clear";
    // TRANSLATE from an architecture it has: ProgramArchitectureTranslator's checks.
    if (!clear && e.types().architecture()) {
      const std::optional<LanguageInfo> old = info(e.types().architecture()->first);
      if (old && wanted) {
        if (old->processor != wanted->processor) {
          return fail(Errc::Unsupported, "Architecture processors differ: " + old->processor + " vs " + wanted->processor);
        }
        if (old->size > wanted->size) {
          return fail(Errc::Unsupported, "Old language has larger default address space (" + std::to_string(old->size) + "-bit vs. " + std::to_string(wanted->size) +
                                             "-bit) than the new language");
        }
      }
    }
    return e.set_archive_architecture(edit::ArchiveArchitecture{language, version, f.s("compiler")}, clear);
  }
  if (kind == "function_capture") {
    // CaptureFunctionDataTypesCmd: in one transaction, a definition of each function whose entry
    // is in the set (getFunctions(set, true)), resolved with the handler (null: the default).
    const listing::ListingModel* from = archives.self;
    if (item.has("from")) {
      from = archives.programs ? archives.programs(f.s("from")) : nullptr;
      if (from == nullptr) return fail(Errc::NotFound, "no open program " + f.s("from"));
    }
    if (from == nullptr) return fail(Errc::InvalidArgument, "function_capture needs `from`, the program whose functions it captures");
    const program::Program& p = from->program();
    std::vector<std::string> category{"_CAPTURED_FROM_" + p.name()};
    if (item.has("category")) {
      auto named = category_path(f.s("category"));
      if (!named) return std::unexpected(named.error());
      category = *named;
    }
    std::optional<program::AddressSet> set;
    if (const Value* ranges = item.get("ranges"); ranges != nullptr && ranges->as_list() != nullptr) {
      set.emplace();
      for (const Value& r : *ranges->as_list()) {
        auto first = parse_address(p, *r.find("address")->as_text());
        if (!first) return std::unexpected(first.error());
        const Value* end = r.find("end");
        auto last = end != nullptr ? parse_address(p, *end->as_text()) : first;
        if (!last) return std::unexpected(last.error());
        set->add(*first, *last);
      }
    }
    const edit::CaptureSource capture{p.profile(), from->symbols(), from->functions(), from->types()};
    std::map<std::int64_t, edit::DataTypePtr> types;
    Result<void> done;
    for (const auto& [entry, function] : from->functions().entries()) {
      if (set && !set->contains(entry)) continue;
      constexpr int kPlate = 3;
      auto def = edit::captured_signature(capture, *function, from->comment_at(entry, kPlate), category, types);
      if (!def) {
        done = std::unexpected(def.error());
        break;
      }
      auto id = e.resolve(*def, handler_of());
      if (!id) {
        done = std::unexpected(id.error());
        break;
      }
    }
    edit::release_archive_types(types);
    return done;
  }
  // Sync with a source archive (DataTypeSynchronizer).
  if (kind == "type_update" || kind == "type_sync_times" || kind == "type_disassociate" || kind == "type_sync_mark" || kind == "type_associate") {
    auto owner = type_text(e, f.s("type"));
    if (!owner) return std::unexpected(owner.error());
    // A pointer or an array has no source archive of its own: disassociating it, or marking it
    // committed, does nothing (PointerDB, ArrayDB).
    const bool derived = owner->kind == edit::TypeSpec::Kind::Pointer || owner->kind == edit::TypeSpec::Kind::Array;
    if (derived && (kind == "type_disassociate" || kind == "type_sync_mark")) return {};
    if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id <= 0) return fail(Errc::NotFound, "no stored data type " + f.s("type"));
    if (kind == "type_disassociate") return e.disassociate_type(owner->id);
    if (kind == "type_sync_mark") return e.sync_mark_committed(owner->id);
    auto from = source(f.s(kind == "type_associate" ? "archive" : "from"));
    if (!from) return std::unexpected(from.error());
    const program::DataTypeManager& archive = *from->first;
    if (kind == "type_associate") {
      // The archive as a source archive: its identity, name and kind (DataTypeManager.getLocalSourceArchive).
      edit::SourceArchive source{archive.universal_id(), archive.manager_name(), edit::ArchiveKind::File, std::nullopt, 0, false};
      if (const auto own = archive.source_archives().find(0); own != archive.source_archives().end()) {
        source.kind = static_cast<edit::ArchiveKind>(own->second.type == 0 ? 1 : own->second.type);
        source.domain_file_id = own->second.domain_file_id;
        source.last_sync = own->second.last_sync;
      }
      // `commit`: as commitAssumingTransactionsOpen gives it, this manager's record of the archive,
      // which it must have.
      const bool commit = item.has("commit") && f.b("commit");
      if (commit && !e.types().source_archives().contains(archive.universal_id())) return fail(Errc::NotFound, "no source archive " + archive.manager_name());
      return e.associate_type(owner->id, source, commit);
    }
    if (kind == "type_sync_times") return e.sync_times(owner->id, archive);
    auto updated = e.sync_update(owner->id, archive);
    if (!updated) return std::unexpected(updated.error());
    made = *updated;
    return {};
  }
  if (kind == "type_commit") {
    // The source archive's side of a commit: the client's type (`type`, in `from`) made this one's.
    auto from = source(f.s("from"));
    if (!from) return std::unexpected(from.error());
    const program::DataTypeRecord* t = from->first->listed_named(f.s("type"));
    if (t == nullptr) return fail(Errc::NotFound, "no type " + f.s("type") + " in " + f.s("from"));
    auto committed = e.sync_commit_from(*from->first, t->id);
    if (!committed) return std::unexpected(committed.error());
    made = *committed;
    return {};
  }
  if (kind == "archive_mark_synchronized") {
    auto from = source(f.s("from"));
    if (!from) return std::unexpected(from.error());
    return e.mark_synchronized(*from->first);
  }
  if (kind == "archive_sync_clean" || kind == "archive_refresh_sync") {
    // reSyncOutOfSyncInTimeOnlyDataTypes, and reSyncDataTypes (Refresh Sync Indicators).
    auto from = source(f.s("from"));
    if (!from) return std::unexpected(from.error());
    auto done = kind == "archive_sync_clean" ? e.sync_clean(*from->first) : e.sync_refresh(*from->first);
    if (!done) return std::unexpected(done.error());
    return {};
  }
  if (kind == "archive_remove_source" || kind == "archive_source_name") {
    // removeSourceArchive (the archive need not be open: `archive_id`, its universal id in hex),
    // and Update Source Archive Names (the open archive's name).
    std::int64_t id = 0;
    if (item.has("archive_id")) {
      const std::string text = f.s("archive_id");
      try {
        std::size_t used = 0;
        id = static_cast<std::int64_t>(std::stoull(text, &used, 16));
        if (used != text.size()) throw std::invalid_argument(text);
      } catch (const std::exception&) {
        return fail(Errc::InvalidArgument, "archive_id isn't a universal id in hex: " + text);
      }
    }
    const program::DataTypeManager* open = nullptr;
    if (item.has("from")) {
      auto from = source(f.s("from"));
      if (!from) return std::unexpected(from.error());
      open = from->first;
      if (id == 0) id = open->universal_id();
    }
    if (id == 0) return fail(Errc::InvalidArgument, kind + " needs `from` or `archive_id`");
    if (kind == "archive_remove_source") return e.remove_source_archive(id);
    if (open == nullptr) return fail(Errc::InvalidArgument, "archive_source_name needs `from`, the open archive");
    return e.rename_source_archive(id, open->manager_name());
  }
  if (kind == "type_copy") {
    // DataTypeTreeCopyMoveTask.copyDataType.
    auto category = category_path(f.s("category"));
    if (!category) return std::unexpected(category.error());
    Result<std::int64_t> id = fail(Errc::Internal, "");
    if (item.has("from")) {
      auto from = source(f.s("from"));
      if (!from) return std::unexpected(from.error());
      const program::DataTypeRecord* t = from->first->listed_named(f.s("type"));
      if (t == nullptr) return fail(Errc::NotFound, "no type " + f.s("type") + " in " + f.s("from"));
      auto type = edit::archive_type(*from->first, t->id, *from->second);
      if (!type) return std::unexpected(type.error());
      // To the root, a type of another manager keeps its own category: made first (createCategory),
      // and kept though the type resolves to one that's elsewhere.
      const std::vector<std::string> to = category->empty() ? (*type)->category : *category;
      if (auto made_category = e.create_category(to); !made_category) return std::unexpected(made_category.error());
      id = e.add_type_to(to, *type, handler_of());
    } else {
      auto owner = type_text(e, f.s("type"));
      if (!owner) return std::unexpected(owner.error());
      if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id <= 0) return fail(Errc::NotFound, "no stored data type " + f.s("type"));
      id = e.copy_type_to(owner->id, *category, handler_of());
    }
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  }
  if (kind == "category_copy") {
    // DataTypeTreeCopyMoveTask.copyCategory, then Category.copyCategory: the categories below and
    // the types in each by name.
    auto path = category_path(f.s("path"));
    if (!path) return std::unexpected(path.error());
    auto to = category_path(f.s("to"));
    if (!to) return std::unexpected(to.error());
    if (path->empty()) return fail(Errc::InvalidArgument, "the root category isn't copied");
    const bool same = !item.has("from");
    if (same && to->size() >= path->size() && std::equal(path->begin(), path->end(), to->begin())) {
      return fail(Errc::InvalidArgument, "Cannot copy a parent node onto a child node. Moving " + f.s("path") + " to " + f.s("to"));
    }
    const program::DataTypeManager* types = nullptr;  // another manager's; this one's is read as it is now
    std::map<std::int64_t, edit::DataTypePtr>* cache = nullptr;
    if (!same) {
      auto from = source(f.s("from"));
      if (!from) return std::unexpected(from.error());
      types = from->first;
      cache = from->second;
    }
    const auto join_path = [](const std::vector<std::string>& parts) {
      std::string out;
      for (const std::string& p : parts) out += "/" + p;
      return out.empty() ? std::string("/") : out;
    };
    // CategoryDB.copyCategory: the category made (or what's there), those below it copied first,
    // then its types; each list by name, as the source has them now.
    const std::vector<std::string> paths = same ? e.types().category_paths() : types->category_paths();
    // getCategory(path): a category that isn't there has nothing to copy.
    if (std::ranges::find(paths, join_path(*path)) == paths.end()) return fail(Errc::NotFound, "no category " + join_path(*path));
    const std::function<Result<void>(const std::vector<std::string>&, const std::vector<std::string>&)> copy =
        [&](const std::vector<std::string>& at, const std::vector<std::string>& into) -> Result<void> {
      std::vector<std::string> made_path = into;
      made_path.push_back(at.back());
      if (auto r = e.create_category(made_path); !r) return std::unexpected(r.error());
      const std::string where = join_path(at);
      const std::string prefix = where + "/";
      std::vector<std::string> below;
      for (const std::string& p : paths) {
        if (p.starts_with(prefix) && p.find('/', prefix.size()) == std::string::npos) below.push_back(p.substr(prefix.size()));
      }
      std::ranges::sort(below);
      for (const std::string& name : below) {
        std::vector<std::string> next = at;
        next.push_back(name);
        if (auto r = copy(next, made_path); !r) return r;
      }
      // This manager's types are read as they are now: the editor reads them again after an edit.
      const program::DataTypeManager* now = same ? &e.types() : types;
      std::vector<std::pair<std::string, std::int64_t>> in;
      for (const program::DataTypeRecord* t : now->listed()) {
        if (now->type_category(t->id) == where) in.emplace_back(now->name(t->id), t->id);
      }
      std::ranges::sort(in);
      for (const auto& [name, id] : in) {
        Result<std::int64_t> added = fail(Errc::Internal, "");
        if (same) {
          added = e.copy_type_to(id, made_path, handler_of(), false);
        } else {
          auto type = edit::archive_type(*types, id, *cache);
          if (!type) return std::unexpected(type.error());
          added = e.add_type_to(made_path, *type, handler_of());
        }
        if (!added) return std::unexpected(added.error());
      }
      return {};
    };
    if (auto r = copy(*path, *to); !r) return r;
    return {};
  }
  if (kind == "type_define") {
    auto parsed = type_definition(e, item);
    if (!parsed) return std::unexpected(parsed.error());
    auto id = e.define_type(*parsed);
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  }
  if (kind == "type_resolve") {
    auto type = type_text(e, f.s("type"));
    if (!type) return std::unexpected(type.error());
    auto id = e.resolve_type(*type);
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  }
  if (kind == "category_create" || kind == "category_rename" || kind == "category_move" || kind == "category_delete") {
    auto path = category_path(f.s("path"));
    if (!path) return std::unexpected(path.error());
    if (kind == "category_delete") {
      auto gone = e.remove_category(*path);
      return gone ? Result<void>{} : Result<void>(std::unexpected(gone.error()));
    }
    if (kind == "category_create") {
      auto made = e.create_category(*path);
      return made ? Result<void>{} : Result<void>(std::unexpected(made.error()));
    }
    if (kind == "category_rename") return e.rename_category(*path, f.s("name"));
    auto to = category_path(f.s("to"));
    if (!to) return std::unexpected(to.error());
    return e.move_category(*path, *to);
  }
  // An edit of a stored type: the type by its path.
  auto owner = type_text(e, f.s("type"));
  if (!owner) return std::unexpected(owner.error());
  if (kind == "type_merge") {
    if (e.manager_kind() != edit::ArchiveKind::Program) return fail(Errc::InvalidArgument, "Merge target must be a program datatype.");
    if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id <= 0) return fail(Errc::InvalidArgument, "Merge target must be a program datatype.");
    auto from = type_text(e, f.s("from"));
    if (!from) return std::unexpected(from.error());
    if (from->kind != edit::TypeSpec::Kind::Stored || from->id <= 0) return fail(Errc::InvalidArgument, "Merge source must be a program datatype.");
    auto warnings = e.merge_types(owner->id, from->id);
    if (!warnings) return std::unexpected(warnings.error());
    return {};
  }
  if (kind == "type_replace") {
    if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id <= 0) return fail(Errc::InvalidArgument, "Datatype to replace is not contained in this datatype manager.");
    auto with = type_text(e, f.s("with"));
    if (!with) return std::unexpected(with.error());
    auto id = e.replace_type(owner->id, *with, item.has("update_category") && f.b("update_category"));
    if (!id) return std::unexpected(id.error());
    made = *id;
    return {};
  }
  if (kind == "type_delete") {
    // A type that isn't the manager's (a built-in it doesn't hold) isn't removed, and that's all.
    if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id <= 0) return {};
    auto gone = e.remove_type(owner->id);
    return gone ? Result<void>{} : Result<void>(std::unexpected(gone.error()));
  }
  if (kind == "type_rename" || kind == "type_move" || kind == "type_description") {
    if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id == 0) return fail(Errc::NotFound, "no stored data type " + f.s("type"));
    if (kind == "type_rename") return e.set_type_name(owner->id, f.s("name"));
    if (kind == "type_description") return e.set_type_description(owner->id, item.has("description") ? std::optional<std::string>(f.s("description")) : std::nullopt);
    auto category = category_path(f.s("category"));
    if (!category) return std::unexpected(category.error());
    if (item.has("handler")) return e.move_type_to(owner->id, *category, handler_of());
    return e.set_type_category(owner->id, *category);
  }
  // An edit of a stored type's members, the member's type as written.
  owner = type_text(e, f.s("type"));
  if (!owner) return std::unexpected(owner.error());
  if (owner->kind != edit::TypeSpec::Kind::Stored || owner->id == 0) return fail(Errc::NotFound, "no stored data type " + f.s("type"));
  if (kind == "type_member_delete") {
    std::vector<int> ordinals;
    if (const Value* list = item.get("ordinals"); list != nullptr && list->as_list() != nullptr) {
      for (const Value& v : *list->as_list()) ordinals.push_back(static_cast<int>(v.as_int().value_or(-1)));
    }
    return e.delete_composite_components(owner->id, ordinals);
  }
  if (kind == "type_member_clear") return e.clear_struct_component(owner->id, f.n("ordinal"));
  if (kind == "type_member_edit") {
    // A key left out stays; null or blank clears.
    const auto nullable = [&](const char* key) -> std::optional<std::optional<std::string>> {
      const Value* v = item.get(key);
      if (v == nullptr) return std::nullopt;
      if (const std::string* t = v->as_text()) return std::optional<std::string>(*t);
      return std::optional<std::string>{};
    };
    return e.set_component_text(owner->id, f.n("ordinal"), nullable("name"), nullable("comment"));
  }
  if (kind == "type_member_fit") {
    // dataTypeSizeChanged matches its members' types by identity: a stored type; anything written
    // that isn't one (a pointer or array made as it's read) matches nothing and makes nothing.
    auto member = type_text(e, f.s("member"));
    if (!member) return std::unexpected(member.error());
    if (member->kind != edit::TypeSpec::Kind::Stored || member->id == 0) return {};
    return e.fit_components(owner->id, member->id);
  }
  if (kind == "type_enum_add") {
    return e.add_enum_value(owner->id, f.s("name"), f.i("value"), item.has("comment") ? std::optional<std::string>(f.s("comment")) : std::nullopt);
  }
  if (kind == "type_enum_remove") return e.remove_enum_value(owner->id, f.s("name"));
  if (kind == "type_replace_definition") {
    const Value* define = item.get("define");
    auto def = type_definition(e, Item{"type_define", define != nullptr && define->as_object() != nullptr ? *define->as_object() : Value::Object{}});
    if (!def) return std::unexpected(def.error());
    return e.replace_definition(owner->id, *def);
  }
  if (kind == "type_setting") {
    std::optional<std::variant<std::int64_t, std::string>> value;
    if (const Value* v = item.get("value"); v != nullptr) {
      if (const std::string* t = v->as_text()) {
        value = *t;
      } else if (const auto i = v->as_int()) {
        value = *i;
      }
    }
    return e.set_default_setting(owner->id, item.has("ordinal") ? std::optional<int>(f.n("ordinal")) : std::nullopt, f.s("name"), value);
  }
  if (kind == "type_length") return e.set_struct_length(owner->id, f.n("length"));
  if (kind == "type_packing" || kind == "type_alignment") {
    // A word, or a value.
    const Value* v = item.get(kind == "type_packing" ? "packing" : "alignment");
    const std::optional<std::string> word = v != nullptr && v->as_text() != nullptr ? std::optional<std::string>(*v->as_text()) : std::nullopt;
    const std::optional<std::int64_t> value = v != nullptr ? v->as_int() : std::nullopt;
    if (kind == "type_packing") {
      if (word == "disabled") return e.set_composite_packing(owner->id, std::nullopt);
      if (word == "default") return e.set_composite_packing(owner->id, 0);
      if (!value || *value <= 0) return fail(Errc::InvalidArgument, "packing is \"disabled\", \"default\" or a positive value");
      return e.set_composite_packing(owner->id, static_cast<int>(*value));
    }
    if (word == "machine") return e.set_composite_alignment(owner->id, -1);
    if (word == "default") return e.set_composite_alignment(owner->id, 0);
    if (!value || *value <= 0) return fail(Errc::InvalidArgument, "alignment is \"default\", \"machine\" or a positive value");
    return e.set_composite_alignment(owner->id, static_cast<int>(*value));
  }
  const auto text = [&](const char* key) { return item.has(key) ? std::optional<std::string>(f.s(key)) : std::nullopt; };
  if (kind == "type_bitfield_insert") {
    auto base = type_text(e, f.s("base"));
    if (!base) return std::unexpected(base.error());
    edit::Editor::BitFieldPlace at;
    if (item.has("ordinal")) at.ordinal = f.n("ordinal");
    if (item.has("offset")) at.offset = f.n("offset");
    at.byte_width = f.n("byte_width");
    at.bit_offset = f.n("bit_offset");
    return e.insert_composite_bitfield(owner->id, at, *base, f.n("bits"), text("name"), text("comment"));
  }
  auto member = type_text(e, f.s(kind == "type_function_return" ? "return" : "member"));
  if (!member) return std::unexpected(member.error());
  const int length = item.has("length") ? f.n("length") : -1;
  if (kind == "type_member_insert") {
    if (item.has("offset")) return e.insert_struct_component_at(owner->id, f.n("offset"), *member, length, text("name"), text("comment"));
    if (!item.has("ordinal")) return fail(Errc::InvalidArgument, "type_member_insert takes an ordinal or an offset");
    return e.insert_composite_component(owner->id, f.n("ordinal"), *member, length, text("name"), text("comment"));
  }
  if (kind == "type_member_replace") {
    if (item.has("ordinal")) return e.replace_composite_component(owner->id, f.n("ordinal"), *member, length, text("name"), text("comment"));
    if (!item.has("offset")) return fail(Errc::InvalidArgument, "type_member_replace takes an offset or an ordinal");
    return e.replace_struct_component(owner->id, f.n("offset"), *member, length, text("name"), text("comment"));
  }
  if (kind == "type_member_add") return e.add_composite_component(owner->id, *member, length, text("name"), text("comment"));
  if (kind == "type_function_return") return e.set_definition_return(owner->id, *member);
  if (kind == "type_function_argument") return e.replace_definition_argument(owner->id, f.n("ordinal"), text("name"), *member, text("comment"));
  return fail(Errc::Unsupported, "no type op " + kind);
}

Result<void> apply_item(Session& s, Target& t, const Item& item) {
  edit::Editor& e = s.editor();
  const program::Program& p = s.program();
  const Fields f{item};
  const std::string& kind = item.op;
  const int source = source_of(e, item.source);
  const auto address = [&](std::string_view name) { return parse_address(p, f.s(name)); };
  // A loader's block in a segmented space keeps the segment the item gives (MzLoader's
  // seg:0000 starts), unless a conflict put it in an overlay.
  const auto keep_segment = [&](program::Address start) -> Result<void> {
    if (!item.has("segment") || start.space->is_overlay()) return {};
    return e.set_block_segment(start, static_cast<std::uint32_t>(f.i("segment")));
  };

  if (kind == "undo" || kind == "redo") return s.history(kind == "undo");
  if (kind == "register_values_from_type") {
    // DumpFile.setProgramContext: each member of a structure in an archive (through typedefs)
    // read as a pointer-sized value of the file at its offset, by its name upper-cased; at the
    // address the program counter's member gives, every register a member names takes its value.
    if (!t.attachment) return fail(Errc::InvalidArgument, "register_values_from_type needs the set's attachments");
    auto from = type_source(s.archives, e.profile(), f.s("archive"));
    if (!from) return std::unexpected(from.error());
    const program::DataTypeManager& types = *from->first;
    const program::DataTypeRecord* found = types.listed_named(f.s("type"));
    if (found == nullptr) return fail(Errc::NotFound, "no type " + f.s("type") + " in " + f.s("archive"));
    const program::DataTypeRecord* st = types.find(types.typedef_base(found->id));
    if (st == nullptr || program::type_kind(st->id) != program::TypeKind::Composite || st->is_union) return {};
    const auto bytes = t.attachment(f.s("attachment"));
    if (!bytes) return fail(Errc::NotFound, "no attachment " + f.s("attachment"));
    const std::int64_t base = f.i("offset");
    const int size = f.i("pointer_bits") == 32 ? 4 : 8;
    std::map<std::string, std::int64_t> values;
    for (const program::TypeComponent& c : st->components) {
      if (!c.name) return fail(Errc::InvalidArgument, "java.lang.NullPointerException: a member with no name");
      const std::int64_t at = base + c.offset;
      if (at < 0 || static_cast<std::uint64_t>(at) + static_cast<std::uint64_t>(size) > bytes->size()) continue;  // the IOException's Msg.error
      std::uint64_t v = 0;
      for (int i = 0; i < size; ++i) v |= std::to_integer<std::uint64_t>((*bytes)[static_cast<std::size_t>(at + i)]) << (8 * i);
      std::string key = *c.name;
      for (char& ch : key) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
      values[key] = size == 4 ? static_cast<std::int32_t>(v) : static_cast<std::int64_t>(v);
    }
    const program::Register* pc = p.registers().program_counter();
    if (pc == nullptr) return {};
    const auto pc_value = values.find(pc->name);
    if (pc_value == values.end()) return {};
    const program::AddressSpace* space = p.addresses().default_space();
    std::uint64_t offset = static_cast<std::uint64_t>(pc_value->second);
    if (space->bits < 64 && pc_value->second < 0) offset += space->max_offset() + 1;  // makeValidOffset's sign extension
    const program::Address where{space, offset};
    return s.step(kind, [&]() -> Result<void> {
      for (const auto& [name, value] : values) {
        if (p.registers().find(name) == nullptr) continue;
        if (auto r = e.set_register_value(name, where, where, static_cast<std::uint64_t>(value)); !r) return r;
      }
      return {};
    });
  }
  if (about_types(kind)) {
    std::optional<std::int64_t> made;
    std::optional<cparse::ParseOutcome> parsed;
    const auto before = kind == "type_parse" ? cparse::count_types(e.types()) : std::map<std::string, std::size_t>{};
    s.archives.self = s.model();
    if (auto r = s.step(kind, [&]() { return type_op(e, item, made, s.archives, &parsed); }); !r) return r;
    if (made) s.result = Value::text(e.type_path(*made));
    if (parsed) {
      for (const auto& [k, n] : cparse::count_types(e.types())) {
        const auto was = before.find(k);
        const std::size_t had = was == before.end() ? 0 : was->second;
        if (n > had) parsed->made[k] = n - had;
      }
      parsed->count = e.types().listed().size();
      s.result = parse_summary(*parsed);
    }
    return {};
  }
  if (kind == "relocation_fixup") {
    // Two steps, as a step doesn't see the bytes it writes: the second reads the code again.
    auto before = address("old");
    if (!before) return std::unexpected(before.error());
    auto after = address("new");
    if (!after) return std::unexpected(after.error());
    if (auto r = need_model(s); !r) return r;
    std::vector<edit::Editor::StashedInstruction> stashed;
    if (auto r = s.step(kind, [&]() -> Result<void> {
          auto done = e.fix_relocations(*before, *after, *s.model());
          if (!done) return std::unexpected(done.error());
          stashed = std::move(*done);
          return {};
        });
        !r) {
      return r;
    }
    if (stashed.empty()) return {};
    return s.step(kind, [&]() { return e.restore_instructions(stashed, *s.model()); });
  }
  if (kind == "diff_apply") {
    // Program Diff's Apply: ProgramMergeManager.merge of the differences from `from`,
    // computed now, within `within` (all memory in common without), as the settings say. A
    // part that reads what one before it wrote is a step of its own, joined to the rest.
    if (auto r = need_model(s); !r) return r;
    listing::ListingModel* from = s.archives.programs ? s.archives.programs(f.s("from")) : nullptr;
    if (from == nullptr) return fail(Errc::NotFound, "no open program " + f.s("from"));
    diff::ProgramDiffOptions options;
    const std::string align = item.text_or("align", "same");
    options.align = align == "image_base" ? diff::DiffAlign::ImageBase : align == "blocks" ? diff::DiffAlign::Blocks : diff::DiffAlign::Same;
    auto map = diff::AddressMap::make(p, from->program(), options.align);
    if (!map) return std::unexpected(map.error());
    auto found = diff::diff_programs(*s.model(), *from, options);
    if (!found) return std::unexpected(found.error());
    // ProgramDiffPlugin's apply set: what's asked for, of the memory both have.
    program::AddressSet merge_set;
    if (const Value* within = item.get("within"); within != nullptr && within->as_list() != nullptr) {
      for (const Value& v : *within->as_list()) {
        const Value* first = v.find("address");
        const Value* last = v.find("end");
        if (first == nullptr || last == nullptr || first->as_text() == nullptr || last->as_text() == nullptr) return fail(Errc::InvalidArgument, "a range needs its address and end");
        auto a = parse_address(p, *first->as_text());
        if (!a) return std::unexpected(a.error());
        auto b = parse_address(p, *last->as_text());
        if (!b) return std::unexpected(b.error());
        merge_set.add(*a, *b);
      }
      merge_set = merge_set.intersection(found->in_common);
    } else {
      merge_set = found->in_common;
    }
    using detail::MergeChoice;
    detail::MergeChoices choices;
    const auto choice = [&](std::string_view name, MergeChoice& into) {
      if (!item.has(name)) return;
      const std::string v = f.s(name);
      into = v == "ignore" ? MergeChoice::Ignore : v == "merge" ? MergeChoice::Merge : MergeChoice::Replace;
    };
    choice("program_context", choices.program_context);
    choice("bytes", choices.bytes);
    choice("code_units", choices.code_units);
    choice("references", choices.references);
    choice("plate_comments", choices.plate_comments);
    choice("pre_comments", choices.pre_comments);
    choice("eol_comments", choices.eol_comments);
    choice("repeatable_comments", choices.repeatable_comments);
    choice("post_comments", choices.post_comments);
    choice("bookmarks", choices.bookmarks);
    choice("properties", choices.properties);
    choice("functions", choices.functions);
    choice("function_tags", choices.function_tags);
    choice("source_map", choices.source_map);
    if (item.has("labels")) {
      const std::string v = f.s("labels");
      choices.labels = v == "ignore" ? MergeChoice::Ignore : v == "replace" ? MergeChoice::Replace : MergeChoice::Merge;
      choices.primary_label = v == "merge_primary";
    }
    bool first_step = true;
    const detail::MergeStep step = [&](const std::function<Result<void>()>& body) -> Result<void> {
      auto r = s.step(kind, body, !first_step);
      first_step = false;
      return r;
    };
    auto messages = detail::merge_differences(e, *s.model(), *from, *map, *found, merge_set, choices, step);
    if (!messages) return std::unexpected(messages.error());
    if (!messages->empty()) s.result = Value::text(*messages);
    return {};
  }
  if (kind == "file_bytes") {
    if (!t.attachment) return fail(Errc::InvalidArgument, "file_bytes needs the set's attachments");
    const auto bytes = t.attachment(f.s("attachment"));
    if (!bytes) return fail(Errc::NotFound, "no attachment " + f.s("attachment"));
    const std::uint64_t offset = f.u("offset"), size = f.u("size");
    if (offset > bytes->size() || size > bytes->size() - offset) return fail(Errc::InvalidArgument, "file_bytes reaches past its attachment");
    std::int64_t id = 0;
    if (auto r = s.step(kind, [&]() -> Result<void> {
          auto made = e.create_file_bytes(f.s("name"), static_cast<std::int64_t>(offset), bytes->subspan(offset, size));
          if (!made) return std::unexpected(made.error());
          id = *made;
          return {};
        });
        !r) {
      return r;
    }
    s.result = Value::integer(static_cast<std::int64_t>(s.file_bytes.size()));
    s.file_bytes.push_back(id);
    return {};
  }
  if (kind == "block_from_file") {
    // MemoryBlockUtils.createInitializedBlock(FileBytes): a conflict puts it in an overlay instead.
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    const std::int64_t index = f.i("file_bytes");
    if (index < 0 || static_cast<std::size_t>(index) >= s.file_bytes.size()) return fail(Errc::InvalidArgument, "no file_bytes item " + std::to_string(index));
    const std::uint64_t length = f.u("length");
    bool overlay = f.b("overlay");
    if (!overlay && length > 0) {
      for (const program::MemoryBlock& b : p.blocks()) {
        if (b.start.space == at->space && b.start.offset <= at->offset + length - 1 && at->offset <= b.end().offset) overlay = true;
      }
      if (overlay) {
        say(t, "Conflict attempting to create memory block: " + f.s("name") + " at address " + program::ghidra_address_string(*at) +
                   " Created block in new overlay instead");
      }
    }
    std::optional<std::string> comment, block_source;
    if (item.has("comment")) comment = f.s("comment");
    if (item.has("source")) block_source = f.s("source");
    const auto flags = static_cast<std::uint8_t>(item.has("flags") ? f.i("flags") : 4);
    return s.step(kind, [&]() -> Result<void> {
      auto start = e.create_file_block(f.s("name"), *at, s.file_bytes[static_cast<std::size_t>(index)], f.u("offset"), length, overlay);
      if (!start) return std::unexpected(start.error());
      s.result = Value::text(start->str());
      if (auto r = keep_segment(*start); !r) return r;
      if (auto r = e.set_block_attributes(*start, comment, block_source, flags); !r) return r;
      return e.rename_fragments_at(*start, f.s("name"));
    });
  }
  if (kind == "block_from_bytes") {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    if (!t.attachment) return fail(Errc::InvalidArgument, "block_from_bytes needs the set's attachments");
    const auto bytes = t.attachment(f.s("attachment"));
    if (!bytes) return fail(Errc::NotFound, "no attachment " + f.s("attachment"));
    const std::uint64_t offset = f.u("offset"), length = f.u("length");
    if (offset > bytes->size() || length > bytes->size() - offset) return fail(Errc::InvalidArgument, "block_from_bytes reaches past its attachment");
    bool overlay = f.b("overlay");
    if (!overlay && length > 0) {
      for (const program::MemoryBlock& b : p.blocks()) {
        if (b.start.space == at->space && b.start.offset <= at->offset + length - 1 && at->offset <= b.end().offset) overlay = true;
      }
      if (overlay) {
        say(t, "Conflict attempting to create memory block: " + f.s("name") + " at address " + program::ghidra_address_string(*at) +
                   " Created block in new overlay instead");
      }
    }
    std::optional<std::string> comment, block_source;
    if (item.has("comment")) comment = f.s("comment");
    if (item.has("source")) block_source = f.s("source");
    const auto flags = static_cast<std::uint8_t>(item.has("flags") ? f.i("flags") : 4);
    return s.step(kind, [&]() -> Result<void> {
      auto start = e.create_block_from_bytes(f.s("name"), *at, bytes->subspan(offset, length), overlay);
      if (!start) return std::unexpected(start.error());
      s.result = Value::text(start->str());
      if (auto r = keep_segment(*start); !r) return r;
      if (auto r = e.set_block_attributes(*start, comment, block_source, flags); !r) return r;
      return e.rename_fragments_at(*start, f.s("name"));
    });
  }
  if (kind == "block_from_runs") {
    // The block is made as asked (no conflict moves it to an overlay): what goes wrong is the
    // item's error.
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    const std::uint64_t length = f.u("length");
    std::vector<edit::Editor::BlockRun> runs;
    if (const Value* list = item.get("runs"); list != nullptr && list->as_list() != nullptr) {
      if (!t.attachment) return fail(Errc::InvalidArgument, "block_from_runs needs the set's attachments");
      for (const Value& v : *list->as_list()) {
        const Value::Object run = v.as_object() != nullptr ? *v.as_object() : Value::Object{};
        const Value* name = find_member(run, "attachment");
        const auto bytes = name != nullptr && name->as_text() != nullptr ? t.attachment(*name->as_text()) : std::nullopt;
        if (!bytes) return fail(Errc::NotFound, "no attachment for a run");
        const auto number = [&](std::string_view key) -> std::uint64_t {
          const Value* n = find_member(run, key);
          if (n == nullptr) return 0;
          if (auto i = n->as_int()) return static_cast<std::uint64_t>(*i);
          return n->as_uint().value_or(0);
        };
        const std::uint64_t offset = number("offset"), from = number("from"), size = number("length");
        if (from > bytes->size() || size > bytes->size() - from) return fail(Errc::InvalidArgument, "a run reaches past its attachment");
        runs.push_back({offset, bytes->subspan(from, size)});
      }
    }
    std::optional<std::string> comment, block_source;
    if (item.has("comment")) comment = f.s("comment");
    if (item.has("source")) block_source = f.s("source");
    const auto flags = static_cast<std::uint8_t>(item.has("flags") ? f.i("flags") : 4);
    const auto fill = static_cast<std::uint8_t>(item.has("fill") ? f.i("fill") : 0);
    return s.step(kind, [&]() -> Result<void> {
      auto start = e.create_block_from_runs(f.s("name"), *at, length, fill, runs, f.b("overlay"));
      if (!start) return std::unexpected(start.error());
      s.result = Value::text(start->str());
      if (auto r = keep_segment(*start); !r) return r;
      if (auto r = e.set_block_attributes(*start, comment, block_source, flags); !r) return r;
      return e.rename_fragments_at(*start, f.s("name"));
    });
  }
  if (kind == "entry_point") {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    return s.step(kind, [&]() { return e.add_entry_point(*at); });
  }
  if (kind == "image_base_effective") {
    std::optional<Address> at;
    if (item.has("address")) {
      auto a = address("address");
      if (!a) return std::unexpected(a.error());
      at = *a;
    }
    e.set_effective_image_base(at);
    return {};
  }
  if (kind == "language_blocks") return language_blocks(s, t);
  if (kind == "block_uninitialized") {
    // MemoryBlockUtils.createUninitializedBlock: what goes wrong is logged, and nothing is made.
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    std::optional<std::string> comment, block_source;
    if (item.has("comment")) comment = f.s("comment");
    if (item.has("source")) block_source = f.s("source");
    const auto flags = static_cast<std::uint8_t>(item.has("flags") ? f.i("flags") : 4);
    auto made = s.step(kind, [&]() -> Result<void> {
      Address start = *at;
      if (auto r = e.create_block(f.s("name"), *at, f.u("length"), std::nullopt, f.b("overlay")); !r) return r;
      // An overlay's start is in its own space, the newest.
      if (f.b("overlay")) {
        const program::AddressSpace* newest = nullptr;
        for (const auto& space : p.addresses().spaces()) {
          if (space->is_overlay() && space->overlay_base == at->space && (newest == nullptr || space->overlay_id > newest->overlay_id)) newest = space.get();
        }
        if (newest != nullptr) start = Address{newest, at->offset};
      }
      if (auto r = keep_segment(start); !r) return r;
      if (auto r = e.set_block_attributes(start, comment, block_source, flags); !r) return r;
      s.result = Value::text(start.str());
      return e.rename_fragments_at(start, f.s("name"));
    });
    if (!made) {
      say(t, "Failed to create '" + f.s("name") + "' memory block: " + made.error().message);
      s.result = Value{};
    }
    return {};
  }
  if (kind == "block_initialize") {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    return s.step(kind, [&]() { return e.convert_to_initialized(*at, static_cast<std::uint8_t>(f.i("fill"))); });
  }
  if (kind == "block_flags") {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    return s.step(kind, [&]() { return e.set_block_flags(*at, static_cast<std::uint8_t>(f.i("flags"))); });
  }
  if (kind == "block_split_at") {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    return s.step(kind, [&]() { return e.split_block_at(*at); });
  }
  if (kind == "relocation") {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    std::string status = f.s("status");
    for (char& c : status) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    const auto value = compat::Profile::lookup(p.profile().relocation_status, status);
    if (!value) return fail(Errc::Unsupported, "Ghidra " + std::string(p.profile().ghidra_version) + " has no relocation status " + status);
    std::optional<std::vector<std::int64_t>> values;
    if (const Value* v = item.get("values"); v != nullptr && v->as_list() != nullptr) {
      values.emplace();
      for (const Value& x : *v->as_list()) values->push_back(x.as_int().value_or(static_cast<std::int64_t>(x.as_uint().value_or(0))));
    }
    std::optional<std::string> name;
    if (item.has("symbol")) name = f.s("symbol");
    std::optional<std::vector<std::byte>> bytes;
    if (const auto given = item.bytes("bytes")) {
      bytes.emplace();
      for (const std::uint8_t b : *given) bytes->push_back(static_cast<std::byte>(b));
    }
    return s.step(kind, [&]() { return e.add_relocation(*at, *value, f.n("type"), values, f.n("length"), name, bytes); });
  }
  if (kind == "address_set_map") {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    auto end = item.has("end") ? address("end") : Result<Address>(*at);
    if (!end) return std::unexpected(end.error());
    return s.step(kind, [&]() { return e.add_to_address_set_map(f.s("map"), *at, *end); });
  }
  if (kind == "external_library") {
    std::optional<std::string> path;
    if (item.has("path")) path = f.s("path");
    return s.step(kind, [&]() -> Result<void> {
      auto id = e.add_external_library(f.s("name"), path, source);
      if (!id) return std::unexpected(id.error());
      s.result = Value::integer(*id);
      return {};
    });
  }
  if (kind == "external_function") {
    return s.step(kind, [&]() -> Result<void> {
      if (item.has("library")) {
        auto at = e.add_library_function(f.s("library"), f.s("name"), source);
        if (!at) return std::unexpected(at.error());
        s.result = Value::text(at->str());
        return {};
      }
      auto at = e.add_external_function_named(f.s("name"), source);
      if (!at) return std::unexpected(at.error());
      if (*at) s.result = Value::text((*at)->str());
      return {};
    });
  }
  if (kind == "equate_define") {
    return s.step(kind, [&]() -> Result<void> {
      auto id = e.create_equate(f.s("name"), f.i("value"));
      if (!id) return std::unexpected(id.error());
      return {};
    });
  }
  if (kind == "option_set") {
    std::string type = f.s("type");
    for (char& c : type) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    const auto stored = compat::Profile::lookup(p.profile().option_types, type + "_TYPE");
    if (!stored) return fail(Errc::Unsupported, "Ghidra " + std::string(p.profile().ghidra_version) + " has no option type " + type);
    return s.step(kind, [&]() { return e.set_option(f.s("list"), f.s("name"), *stored, f.s("value")); });
  }
  if (kind == "compiler_spec") {
    if (auto r = need_model(s); !r) return r;
    std::vector<std::string> notes;
    if (auto r = s.step(kind, [&]() { return e.set_compiler_spec(f.s("compiler"), *s.model(), &notes); }); !r) return r;
    for (std::string& n : notes) say(t, std::move(n));
    return s.reopen();
  }
  if (kind == "image_base") {
    auto base = address("address");
    if (!base) return std::unexpected(base.error());
    if (auto r = need_model(s); !r) return r;
    if (auto r = s.step(kind, [&]() { return e.set_image_base(*base, *s.model()); }); !r) return r;
    return s.reopen();
  }
  if (kind == "clear_flow") {
    // Clear Flow and Repair (ClearFlowAndRepairCmd over the selection, else the address).
    if (auto r = need_model(s); !r) return r;
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    auto end = item.has("end") ? address("end") : at;
    if (!end) return std::unexpected(end.error());
    program::AddressSet starts;
    starts.add(*at, *end);
    analysis::Manager manager(e, *s.model(), {});
    const std::uint64_t first = e.commits();
    manager.use_steps([&](const std::string&, const std::function<Result<void>()>& body) { return s.step(kind, body, e.commits() != first); });
    Result<void> done = analysis::clear_flow_and_repair(manager, starts, {}, f.b("data", true), f.b("labels", false), f.b("repair", true));
    if (!done) {
      if (auto r = s.abandon_steps(first); !r) return r;
    }
    return done;
  }
  if ((kind == "function_create_at" && f.b("recreate", false)) || kind == "function_create_multiple") {
    // Re-create Function (CreateFunctionCmd with findEntryPoint and recreateFunction), and Create
    // Multiple Functions (CreateMultipleFunctionsCmd): the command's steps joined, each in the
    // model before the next.
    if (auto r = need_model(s); !r) return r;
    auto at = address(kind == "function_create_at" ? "entry" : "address");
    if (!at) return std::unexpected(at.error());
    analysis::Manager manager(e, *s.model(), {});
    const std::uint64_t first = e.commits();
    manager.use_steps([&](const std::string&, const std::function<Result<void>()>& body) { return s.step(kind, body, e.commits() != first); });
    Result<void> done;
    if (kind == "function_create_at") {
      auto made = analysis::create_function(manager, *at, true, true);
      if (!made) done = std::unexpected(made.error());
    } else {
      auto end = address("end");
      if (!end) return std::unexpected(end.error());
      // Each address of the selection no function holds: a function tried there; what one
      // takes in is done with.
      program::AddressSet todo;
      todo.add(*at, *end);
      int made = 0;
      while (!todo.empty()) {
        const Address a = todo.first();
        const program::Function* holder = s.model()->function_containing(a);
        if (holder == nullptr) {
          auto created = analysis::create_function(manager, a, false, false);
          if (created && *created) ++made;
          holder = s.model()->function_containing(a);
        }
        if (holder != nullptr) {
          for (const auto& [b, c] : holder->body) todo.remove(b, c);
        }
        todo.remove(a, a);
      }
      s.result = Value::integer(made);
    }
    if (!done) {
      if (auto r = s.abandon_steps(first); !r) return r;
    }
    return done;
  }
  if (kind == "overlay_rename") {
    // Rename Overlay Space: every address in it reads with its new name, so the model's
    // opened again, as after a new image base.
    if (auto r = s.step(kind, [&]() { return e.rename_overlay_space(f.s("name"), f.s("new_name")); }); !r) return r;
    return s.reopen();
  }
  if (kind == "block_expand") {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    std::optional<Address> start, end;
    if (item.has("start")) {
      auto a = address("start");
      if (!a) return std::unexpected(a.error());
      start = *a;
    }
    if (item.has("end")) {
      auto a = address("end");
      if (!a) return std::unexpected(a.error());
      end = *a;
    }
    // Two steps, joined: the new block made, then joined to the block.
    const std::uint64_t first = e.commits();
    std::optional<edit::Editor::Expansion> made;
    if (auto r = s.step(kind, [&]() -> Result<void> {
          auto x = e.expand_block(*at, start, end);
          if (!x) return std::unexpected(x.error());
          made = std::move(*x);
          return {};
        });
        !r) {
      return r;
    }
    Result<void> joined = s.step(kind, [&]() { return e.join_expansion(*made); }, e.commits() != first);
    if (!joined) {
      if (auto r = s.abandon_steps(first); !r) return r;
    }
    return joined;
  }
  if (kind == "address_table_make" || kind == "address_table_disassemble") {
    if (auto r = need_model(s); !r) return r;
    std::vector<Address> tops;
    for (const Value& v : *item.get("tops")->as_list()) {
      auto a = parse_address(p, *v.find("address")->as_text());
      if (!a) return std::unexpected(a.error());
      tops.push_back(*a);
    }
    analysis::TableQuery query;
    if (item.has("minimum_length")) query.minimum_length = static_cast<int>(f.i("minimum_length"));
    if (item.has("alignment")) query.alignment = static_cast<int>(f.i("alignment"));
    if (item.has("skip")) query.skip = static_cast<int>(f.i("skip"));
    query.shifted = f.b("shifted", true);
    const int offset = item.has("offset") ? static_cast<int>(f.i("offset")) : 0;
    // Each of the command's steps is in the model before the next: one item's steps, joined.
    analysis::Manager manager(e, *s.model(), {});
    const std::uint64_t first = e.commits();
    manager.use_steps([&](const std::string&, const std::function<Result<void>()>& body) { return s.step(kind, body, e.commits() != first); });
    Result<void> done;
    if (kind == "address_table_make") {
      auto made = analysis::make_address_tables(manager, tops, query, offset, f.b("auto_label", true));
      if (!made) done = std::unexpected(made.error());
    } else {
      auto disassembled = analysis::disassemble_address_tables(manager, tops, query, offset);
      if (!disassembled) done = std::unexpected(disassembled.error());
    }
    if (!done) {
      if (auto r = s.abandon_steps(first); !r) return r;
    }
    return done;
  }
  if (kind == "markup_paste") {
    // CodeUnitInfoPasteCmd: Copy Special's Labels and Comments pasted at an address, from what
    // was copied (`infos`, the clipboard's JSON) or from a range of the program (`from`, `end`).
    if (auto r = need_model(s); !r) return r;
    listing::ListingModel& m = *s.model();
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    const bool labels = f.b("labels", true), comments = f.b("comments", true);
    std::vector<copy::MarkupInfo> infos;
    if (item.has("infos")) {
      auto parsed = copy::parse_markup(f.s("infos"));
      if (!parsed) return std::unexpected(parsed.error());
      infos = std::move(parsed->infos);
    } else {
      auto from = address("from");
      if (!from) return std::unexpected(from.error());
      auto end = address("end");
      if (!end) return std::unexpected(end.error());
      program::AddressSet set;
      set.add(*from, *end);
      infos = copy::markup_infos(m, set, labels, comments);
    }
    const auto source_id = [&](const std::string& name) {
      return name == "DEFAULT" ? e.default_source() : name == "ANALYSIS" ? e.analysis_source() : name == "IMPORTED" ? e.imported_source() : name == "AI" ? e.ai_source() : e.user_source();
    };
    const std::uint64_t before = e.commits();
    const auto step = [&](const std::function<Result<void>()>& body) { return s.step(kind, body, e.commits() != before); };
    const auto duplicate = [](const Result<void>& r) { return !r && r.error().message.find("already exists") != std::string::npos; };
    std::string messages;
    bool offcut = false;
    for (const copy::MarkupInfo& info : infos) {
      const program::Address a{at->space, at->offset + static_cast<std::uint64_t>(info.index)};
      // getCodeUnitAt: none inside another code unit, or out of memory.
      const auto unit = m.defined_unit(a);
      if (m.program().block_at(a) == nullptr || (unit && unit->first != a)) {
        offcut = true;
        continue;
      }
      if (labels) {
        // setFunction: its name with the primary symbol's source, then its variables'.
        if (const program::Function* fn = m.function_at(a); fn != nullptr && fn->symbol != nullptr) {
          const std::int64_t fid = fn->symbol->id;
          if (info.function_name) {
            const int src = source_id(info.primary ? info.primary->source : std::string("USER_DEFINED"));
            const std::string name = *info.function_name;
            if (const auto r = step([&] { return e.rename_symbol(fid, name, src); }); duplicate(r)) {
              messages += "Could not set function name--duplicate name: " + name + "\n";
            }
          }
          const auto rename_vars = [&](const std::vector<copy::MarkupVariable>& wanted, bool on_stack) {
            for (const copy::MarkupVariable& w : wanted) {
              const program::Function* now = m.function_at(a);
              if (now == nullptr) return;
              // getVariables(STACK_VARIABLE_FILTER) and getAllVariables: a thunk's are its
              // thunked function's.
              const program::Function& owner = m.functions().resolved(*now);
              std::vector<program::Variable> all = m.functions().parameters(owner);
              for (program::Variable& v : m.functions().local_variables(owner)) all.push_back(std::move(v));
              std::optional<std::int64_t> found;
              for (const program::Variable& v : all) {
                if (found) break;
                if (on_stack) {
                  if (v.storage.is_stack() && v.storage.stack_offset() == w.stack_offset && v.first_use == w.first_use) found = v.symbol;
                } else if (!v.storage.varnodes.empty() && v.storage.varnodes.front().address.str() == w.storage && v.first_use == w.first_use) {
                  found = v.symbol;
                }
              }
              if (!found || *found == 0) continue;  // none, or an auto-parameter, whose name can't be set
              const std::int64_t vid = *found;
              if (const auto r = step([&] { return e.rename_symbol(vid, w.name, source_id(w.source)); }); duplicate(r)) {
                messages += "Could not set " + std::string(on_stack ? "stack " : "") + "variable name--duplicate name: " + info.function_name.value_or("") + "\n";
              }
              if (w.comment) (void)step([&] { return e.set_variable_comment(vid, w.comment); });
            }
          };
          if (!info.stack.empty()) rename_vars(info.stack, true);
          if (!info.vars.empty()) rename_vars(info.vars, false);
        }
        // setLabel: the primary name, then the function's and the others' symbols.
        if (info.has_symbols()) {
          const program::Function* in = m.functions().containing(a);
          const std::int64_t scope = in != nullptr && in->symbol != nullptr ? in->symbol->id : 0;
          bool stop = false;
          if (info.primary && info.primary->source != "DEFAULT") {
            const std::string name = info.primary->name;
            const int src = source_id(info.primary->source);
            const program::Symbol* sym = m.primary_symbol(a);
            Result<void> r;
            if (sym == nullptr || (sym->source != e.default_source() && m.symbols().name(*sym) != name)) {
              r = step([&]() -> Result<void> {
                auto id = e.create_label(a, name, scope, src);
                if (!id) return std::unexpected(id.error());
                return {};
              });
            } else {
              const std::int64_t id = sym->id;
              r = step([&] { return e.rename_symbol(id, name, src); });
            }
            if (duplicate(r)) {
              messages += "Could not set label name--duplicate name: " + name + "\n";
            } else if (!r) {
              stop = true;  // InvalidInputException: logged, and the rest left
            }
          }
          const auto create = [&](const std::vector<copy::MarkupSymbol>& names, std::int64_t parent) {
            for (const copy::MarkupSymbol& n : names) {
              (void)step([&]() -> Result<void> {
                auto id = e.create_label(a, n.name, parent, source_id(n.source));
                if (!id) return std::unexpected(id.error());
                return {};
              });
            }
          };
          if (!stop) {
            if (in != nullptr) create(info.function_scope, scope);
            create(info.others, 0);
          }
        }
      }
      if (comments) {
        // setComments: each kind, the old lines then the new ones it lacks, set as joined (an
        // empty array's "" too, as StringUtils.join gives it).
        for (const int k : {3, 1, 2, 0, 4}) {
          std::vector<std::string> lines;
          // getCommentAsArray: data with no EOL comment of its own gives its component's.
          std::optional<std::string> old = m.comment_at(a, k);
          if (!old && k == 0) old = m.component_comment_at(a);
          if (old && !old->empty()) {  // StringUtilities.toLines: "" has no lines
            std::size_t from = 0;
            while (true) {
              const std::size_t nl = old->find('\n', from);
              lines.push_back(old->substr(from, nl == std::string::npos ? std::string::npos : nl - from));
              if (nl == std::string::npos) break;
              from = nl + 1;
            }
          }
          std::vector<std::string> added = info.comments[static_cast<std::size_t>(k)];
          std::erase_if(added, [&](const std::string& l) { return std::ranges::find(lines, l) != lines.end(); });
          lines.insert(lines.end(), added.begin(), added.end());
          std::string text;
          for (std::size_t i = 0; i < lines.size(); ++i) text += (i == 0 ? "" : "\n") + lines[i];
          if (auto r = step([&] { return e.set_comment(a, static_cast<edit::CommentKind>(k), text); }); !r) return r;
        }
      }
    }
    if (offcut) messages += "Could not paste some comments/labels - address not start of code unit";
    s.result = Value::object({{"pasted", Value::boolean(messages.empty())}, {"message", Value::text(messages)}});
    return {};
  }
  if (kind == "make_string") {
    // MakeStringsTask.makeString: a found string made, as the Strings panel's Make String
    // and Make Char Array do.
    if (auto r = need_model(s); !r) return r;
    listing::ListingModel& m = *s.model();
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    const std::string found_type = f.s("type");
    const compat::BuiltinType* b = nullptr;
    for (const compat::BuiltinType& t : e.types().profile().builtins) {
      if (t.name == found_type && t.repr == "AbstractStringDataType") b = &t;
    }
    if (b == nullptr) return fail(Errc::InvalidArgument, "not a string type: " + found_type);
    // StringDataInstance(type, NO_SETTINGS, memory there, length).
    std::string_view layout = b->string_layout;
    const std::string charset = b->charset.empty() ? std::string("US-ASCII") : std::string(b->charset);
    const int char_size = charset.starts_with("UTF-16") ? 2 : charset.starts_with("UTF-32") ? 4 : 1;
    program::Address first = *at;
    std::int64_t length = f.i("length");
    if (length < 1) return fail(Errc::InvalidArgument, "a string is a byte or more");
    // getCharOffcut: the characters' bytes, after a Pascal string's length; past the string,
    // NULL_INSTANCE, whose address Java can't take (a NullPointerException).
    if (const std::int64_t chars = item.has("offset") ? f.i("offset") : 0; chars != 0) {
      const std::int64_t field = layout == "PASCAL_255" ? 1 : layout == "PASCAL_64k" ? 2 : 0;
      const std::int64_t bytes = field != 0 ? std::max<std::int64_t>(0, field + chars * char_size) : chars * char_size;
      if (bytes < 0 || bytes >= length) return fail(Errc::InvalidArgument, "the offset is past the string's end");
      if (bytes != 0) {
        first = program::Address{first.space, first.offset + static_cast<std::uint64_t>(bytes)};
        length -= bytes;
        if (field != 0) layout = "FIXED_LEN";
      }
    }
    const std::int64_t alignment = std::max<std::int64_t>(1, item.has("alignment") ? f.i("alignment") : 1);
    const auto after = [&](std::int64_t n) { return program::Address{first.space, first.offset + static_cast<std::uint64_t>(n)}; };
    // DataUtilities.findFirstConflictingAddress(…, true): the first data that isn't undefined, or
    // instruction, starting in the range.
    const auto conflict = [&](program::Address from, std::int64_t n) -> std::optional<program::Address> {
      if (n <= 0) return std::nullopt;
      for (const listing::ListingModel::DefinedUnit& u : m.defined_units(from, program::Address{from.space, from.offset + static_cast<std::uint64_t>(n) - 1})) {
        if (u.instruction) return u.first;
        const std::optional<std::string> type = m.data_type_at(u.first);
        if (type && !type->starts_with("undefined")) return u.first;
      }
      return std::nullopt;
    };
    // getPaddingLength: the NULs up to the alignment after it, with Include Alignment Nulls.
    std::int64_t padding = 0;
    if (f.b("alignment_nulls", false) && length % alignment != 0) {
      const std::int64_t pad = alignment - length % alignment;
      std::vector<std::byte> bytes(static_cast<std::size_t>(pad));
      if (p.readable_count(after(length), static_cast<std::uint64_t>(pad)) == static_cast<std::uint64_t>(pad) && p.read(after(length), bytes).has_value() &&
          std::ranges::all_of(bytes, [](std::byte x) { return x == std::byte{0}; })) {
        padding = pad;
      }
    }
    if (const auto in_way = conflict(first, length)) {
      if (!f.b("truncate", false)) {
        s.result = Value::boolean(false);  // hasErrors: in the way, and not to be cut short
        return {};
      }
      length = static_cast<std::int64_t>(in_way->offset - first.offset);
      padding = 0;
    }
    if (padding > 0 && conflict(after(length), padding)) padding = 0;
    // getStringDataTypeGuess.
    const bool wide = charset == "UTF-16", wider = charset == "UTF-32";
    const std::string guess = layout == "PASCAL_255"                ? "PascalString255"
                              : layout == "PASCAL_64k"              ? (wide ? "PascalUnicode" : "PascalString")
                              : layout == "NULL_TERMINATED_UNBOUNDED" ? (wide ? "TerminatedUnicode" : wider ? "TerminatedUnicode32" : "TerminatedCString")
                              : layout == "FIXED_LEN"               ? (charset == "UTF-8" ? "string-utf8" : wide ? "unicode" : wider ? "unicode32" : "string")
                                                                    : "string";
    // Pascal strings get their NULs as Alignment data; the others take them in.
    const bool pascal = guess.starts_with("Pascal");
    if (!pascal) {
      length += padding;
      padding = 0;
    }
    // The built-in types themselves, as getStringDataTypeGuess gives them: never a program's type
    // of the name (a DWARF std::string typedef "string" beside the built-in resolved in).
    std::optional<edit::TypeSpec> type;
    if (f.b("char_array", false)) {
      // getReplacementBaseType, in an array of as many as fit.
      const std::string element = pascal ? "byte" : guess == "unicode" ? "wchar16" : guess == "unicode32" ? "wchar32" : "char";
      const int size = element == "char" ? std::max(1, e.types().organization().char_size) : element == "wchar16" ? 2 : element == "wchar32" ? 4 : 1;
      auto base = e.builtin_type(element);
      if (!base) return fail(Errc::Internal, "no built-in " + element);
      type = edit::TypeSpec::array(*base, static_cast<int>(length / size));
    } else {
      auto base = e.builtin_type(guess);
      if (!base) return fail(Errc::Internal, "no built-in " + guess);
      type = *base;
    }
    const std::uint64_t before = e.commits();
    const auto step = [&](const std::function<Result<void>()>& body) { return s.step(kind, body, e.commits() != before); };
    // DataUtilities.createData with CLEAR_ALL_CONFLICT_DATA; what goes wrong leaves it unmade.
    const bool made = step([&] { return e.apply_data(first, *type, m, edit::ClearData::All, static_cast<int>(length)); }).has_value();
    if (padding != 0) {
      if (auto align = e.builtin_type("Alignment")) (void)step([&] { return e.create_data(after(length), *align, m, false, static_cast<int>(padding)); });
    }
    if (f.b("auto_label", false) && made) {
      // getDefaultLabelPrefix of what was made, then createLabel.
      std::string label = m.label_prefix(first).value_or("");
      if (label.size() > 60) label = label.substr(0, 60) + "@" + program::ghidra_address_string(first);
      const program::Symbol* primary = m.primary_symbol(first);
      Result<void> named;
      if (primary == nullptr) {
        // None, or getPrimarySymbol's dynamic one, which setName makes a stored label.
        named = step([&]() -> Result<void> {
          auto id = e.create_label(first, label, 0, e.analysis_source());
          if (!id) return std::unexpected(id.error());
          return {};
        });
      } else if (primary->source == e.default_source()) {
        named = step([&] { return e.rename_symbol(primary->id, label, e.analysis_source()); });
      } else if (m.symbols().name(*primary) != label) {
        named = step([&]() -> Result<void> {
          auto id = e.create_label(first, label, 0, e.analysis_source());
          if (!id) return std::unexpected(id.error());
          return e.set_primary(*id).transform([](bool) {});
        });
      }
      if (!named) return std::unexpected(named.error());
    }
    s.result = Value::boolean(made);
    return {};
  }
  if (kind == "create_data_over") {
    // CreateDataBackgroundCmd over a selection: a step each, joined, so each sees the last.
    if (auto r = need_model(s); !r) return r;
    program::AddressSet set;
    for (const Value& r : *item.get("ranges")->as_list()) {
      auto first = parse_address(p, *r.find("address")->as_text());
      if (!first) return std::unexpected(first.error());
      const Value* end = r.find("end");
      auto last = end != nullptr ? parse_address(p, *end->as_text()) : first;
      if (!last) return std::unexpected(last.error());
      set.add(*first, *last);
    }
    if (set.empty()) return fail(Errc::InvalidArgument, "no addresses to fill");
    listing::ListingModel& m = *s.model();
    for (const auto& [first, last] : set.ranges()) {
      for (const listing::ListingModel::DefinedUnit& u : m.defined_units(first, last)) {
        if (u.instruction) return fail(Errc::InvalidArgument, "Can't create data because the current selection contains instructions");
      }
    }
    const std::uint64_t before = e.commits();
    const auto step = [&](const std::function<Result<void>()>& body) { return s.step(kind, body, e.commits() != before); };
    // The type, cloned into the program and resolved once.
    std::optional<edit::TypeSpec> type;
    if (auto r = step([&]() -> Result<void> {
          auto t = item.has("from") ? type_from(e, s.archives, f.s("from"), f.s("type")) : e.parse_type(f.s("type"));
          if (!t) return std::unexpected(t.error());
          auto id = e.resolve_type(*t);
          if (!id) return std::unexpected(id.error());
          type = edit::TypeSpec::stored(*id);
          return {};
        });
        !r) {
      return r;
    }
    std::size_t made = 0;
    std::optional<Error> last_error;
    for (const auto& [first, last] : set.ranges()) {
      if (auto r = step([&] { return e.clear_code_units(first, last, false, m); }); !r) return r;
      program::Address at = first;
      while (true) {
        const std::uint64_t left = last.offset - at.offset + 1;
        auto r = step([&] { return e.create_data(at, *type, m, false, static_cast<int>(std::min<std::uint64_t>(left, 0x7fffffff))); });
        if (!r) {
          last_error = r.error();
          break;
        }
        ++made;
        const auto unit = m.defined_unit(at);
        if (!unit || unit->last.offset >= last.offset) break;
        at = program::Address{at.space, unit->last.offset + 1};
      }
    }
    if (made == 0) return fail(Errc::InvalidArgument, last_error ? last_error->message : std::string("Not Enough space to create Data"));
    s.result = Value::integer(static_cast<std::int64_t>(made));
    return {};
  }
  if (kind == "apply_function_types") {
    // ApplyFunctionDataTypesCmd(categories, set, source, always_replace, bookmarks).
    if (auto r = need_model(s); !r) return r;
    std::vector<analysis::DefinitionSource> from;
    for (const Value& v : *item.get("from")->as_list()) {
      const std::string name = *v.find("archive")->as_text();
      auto types = type_source(s.archives, e.profile(), name);
      if (!types) return std::unexpected(types.error());
      std::string category = "/";
      if (const Value* c = v.find("category"); c != nullptr && c->as_text() != nullptr) {
        auto path = category_path(*c->as_text());
        if (!path) return std::unexpected(path.error());
        category.clear();
        for (const std::string& part : *path) category += "/" + part;
        if (category.empty()) category = "/";
        if (category != "/" && !std::ranges::contains(types->first->category_paths(), category)) return fail(Errc::NotFound, "no category " + category + " in " + name);
      }
      from.push_back({types->first, category});
    }
    analysis::ApplyFunctionTypes options;
    if (const Value* ranges = item.get("ranges"); ranges != nullptr && ranges->as_list() != nullptr) {
      options.set.emplace();
      for (const Value& r : *ranges->as_list()) {
        auto first = parse_address(p, *r.find("address")->as_text());
        if (!first) return std::unexpected(first.error());
        const Value* end = r.find("end");
        auto last = end != nullptr ? parse_address(p, *end->as_text()) : first;
        if (!last) return std::unexpected(last.error());
        options.set->add(*first, *last);
      }
    }
    options.source = source;
    options.always_replace = f.b("always_replace", true);
    options.bookmarks = f.b("bookmarks", true);
    // A command's edits are in the program for what it does next: one item's steps, joined.
    analysis::Manager manager(e, *s.model(), {});
    const std::uint64_t first = e.commits();
    manager.use_steps([&](const std::string&, const std::function<Result<void>()>& body) { return s.step(kind, body, e.commits() != first); });
    auto done = analysis::apply_function_data_types(manager, from, options);
    if (!done) {
      if (auto r = s.abandon_steps(first); !r) return r;
    }
    return done;
  }
  if (kind == "analysis_command") {
    if (auto r = need_model(s); !r) return r;
    program::AddressSet entries;
    if (const Value* list = item.get("entries"); list != nullptr && list->as_list() != nullptr) {
      for (const Value& v : *list->as_list()) {
        const Value* at = v.find("address");
        if (at == nullptr || at->as_text() == nullptr) return fail(Errc::InvalidArgument, "an entry needs its address");
        auto a = parse_address(p, *at->as_text());
        if (!a) return std::unexpected(a.error());
        entries.add(*a, *a);
      }
    }
    // A command's edits are in the program for what it does next, so each of its steps is in
    // the model before the next: one item's steps, joined.
    analysis::Manager manager(e, *s.model(), {});
    const std::uint64_t first = e.commits();
    manager.use_steps([&](const std::string&, const std::function<Result<void>()>& body) { return s.step(kind, body, e.commits() != first); });
    auto done = f.s("command") == "function_purge" ? analysis::function_purge_command(manager, entries) : analysis::function_stack_command(manager, entries, true);
    if (!done) {
      if (auto r = s.abandon_steps(first); !r) return r;
    }
    return done;
  }
  const auto symbol = [&]() -> Result<std::int64_t> {
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    const std::string name = f.s("name");
    auto id = e.find_symbol(*at, name, item.has("namespace_id") ? std::optional(f.i("namespace_id")) : std::nullopt);
    if (!id) return std::unexpected(id.error());
    if (!id->has_value()) return fail(Errc::NotFound, "no symbol " + name + " at " + at->str());
    return **id;
  };
  const auto function = [&]() -> Result<std::int64_t> {
    auto at = address("entry");
    if (!at) return std::unexpected(at.error());
    auto id = e.function_at(*at);
    if (!id) return std::unexpected(id.error());
    if (!id->has_value()) return fail(Errc::NotFound, "no function at " + at->str());
    return **id;
  };
  const auto variable = [&]() -> Result<std::int64_t> {
    auto id = function();
    if (!id) return id;
    const std::string wanted = f.s("name");
    auto found = e.find_variable(*id, wanted);
    if (!found) return std::unexpected(found.error());
    if (!found->has_value()) return fail(Errc::NotFound, "no variable " + wanted);
    return **found;
  };
  const auto new_variable = [&](const Value::Object& v) -> Result<edit::NewVariable> {
    edit::NewVariable out;
    if (const Value* name = find_member(v, "name"); name != nullptr && name->as_text() != nullptr) out.name = *name->as_text();
    if (const Value* type = find_member(v, "type"); type != nullptr && type->as_text() != nullptr) {
      auto parsed = e.parse_type(*type->as_text());
      if (!parsed) return std::unexpected(parsed.error());
      out.type = *parsed;
    }
    if (const Value* named = find_member(v, "source"); named != nullptr && named->as_text() != nullptr) {
      const std::string& n = *named->as_text();
      out.source = n == "default" ? e.default_source() : n == "analysis" ? e.analysis_source() : n == "imported" ? e.imported_source() : e.user_source();
    }
    if (const Value* stack = find_member(v, "stack"); stack != nullptr && stack->as_int()) {
      const int size = out.type ? e.type_length(*out.type) : 1;
      out.storage.kind = program::VariableStorage::Kind::Varnodes;
      out.storage.varnodes.push_back({{p.addresses().stack_space(), static_cast<std::uint64_t>(*stack->as_int())}, size});
    }
    if (const Value* reg = find_member(v, "register"); reg != nullptr && reg->as_text() != nullptr) {
      // new ParameterImpl(name, dt, register): the register, its low bytes on a big-endian one.
      const program::Register* r = p.registers().find(*reg->as_text());
      if (r == nullptr) return fail(Errc::NotFound, "no register " + *reg->as_text());
      const int size = out.type ? e.type_length(*out.type) : r->min_bytes();
      if (size > r->min_bytes()) return fail(Errc::InvalidArgument, "Register '" + r->name + "' size too small for specified data type size: " + std::to_string(size));
      std::uint64_t offset = r->offset;
      if (r->big_endian && size < r->num_bytes) offset += static_cast<std::uint64_t>(r->num_bytes - size);
      out.storage.kind = program::VariableStorage::Kind::Varnodes;
      out.storage.varnodes.push_back({{r->space, offset}, size});
    }
    if (const Value* comment = find_member(v, "comment"); comment != nullptr && comment->as_text() != nullptr) out.comment = *comment->as_text();
    return out;
  };
  const auto ref_type = [&]() { return e.ref_type(f.s("type")); };
  const auto from_to = [&](auto then) -> Result<void> {
    auto from = address("from");
    if (!from) return std::unexpected(from.error());
    auto to = address("to");
    if (!to) return std::unexpected(to.error());
    return then(*from, *to, f.n("op_index"));
  };
  const auto parse_type = [&](std::string_view name) { return e.parse_type(f.s(name)); };

  if (kind == "structure_create") {
    // CreateStructureCmd (the Create Structure action): a structure of the code units over `length`
    // bytes (StructureFactory: each data item's type, its label the field name and its EOL comment
    // the comment, an undefined byte undefined), its name made unique in the root category, or
    // `existing`, applied there. The range is cleared and the references from it kept. A new
    // structure is made in a step of its own, joined by the next: createData reads its members
    // (pointers among them), which the editor's types show only once a step ends.
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    if (auto r = need_model(s); !r) return r;
    listing::ListingModel& m = *s.model();
    std::optional<edit::TypeSpec> structure;
    std::string made_path;
    int length = 0;
    if (item.has("existing")) {
      // By its path, as Data Types names it.
      made_path = f.s("existing");
      const program::DataTypeRecord* r = e.types().listed_named(made_path);
      if (r == nullptr || r->kind != program::TypeKind::Composite || r->is_union) return fail(Errc::NotFound, "no structure " + made_path);
      structure = edit::TypeSpec::stored(r->id);
      length = e.type_length(*structure);
    } else {
      length = static_cast<int>(f.i("length"));
    }
    if (length <= 0) return fail(Errc::InvalidArgument, "Structure length must be positive, not " + std::to_string(length));
    if (at->offset + static_cast<std::uint64_t>(length) - 1 < at->offset) return fail(Errc::InvalidArgument, "Can't create structure because length exceeds address space" + std::to_string(length));
    const Address end{at->space, at->offset + static_cast<std::uint64_t>(length) - 1};
    for (const listing::ListingModel::DefinedUnit& u : m.defined_units(*at, end)) {
      if (u.instruction) return fail(Errc::InvalidArgument, "Can't create structure because the current selection contains instructions");
    }
    // CreateStructureCmd clears the length it was given; a structure made longer (a member's data
    // shorter than its grown type) meets what's after, which createData refuses. Refused before
    // anything is kept, where Ghidra's command keeps what it cleared.
    const int cleared = length;
    const Address last{at->space, at->offset + static_cast<std::uint64_t>(cleared) - 1};
    const auto room = [&](int made) -> Result<void> {
      if (made <= cleared) return {};
      const Address beyond{at->space, last.offset + 1}, end_made{at->space, at->offset + static_cast<std::uint64_t>(made) - 1};
      for (const listing::ListingModel::DefinedUnit& u : m.defined_units(beyond, end_made)) {
        if (u.first < beyond) continue;
        return fail(Errc::InvalidArgument, "Conflicting data exists at address " + program::ghidra_address_string(u.first) + " to " + program::ghidra_address_string(u.last));
      }
      return {};
    };
    const std::uint64_t first = e.commits();
    if (structure) {
      if (auto r = room(length); !r) return r;
    } else {
      // ProgramProviderContext.getDataTypeComponents: getDataAt each offset, until there's none.
      edit::TypeDefinition def;
      def.what = edit::DefinedType::What::Structure;
      for (int offset = 0; offset < length;) {
        const Address a{at->space, at->offset + static_cast<std::uint64_t>(offset)};
        if (m.program().block_at(a) == nullptr) break;
        const auto unit = m.defined_unit(a);
        if (unit && unit->first != a) break;  // inside a code unit: no data starts there
        edit::TypeMember member;
        int size = 1;
        if (unit) {
          const program::DefinedData* d = m.defined_data_containing(a);
          if (d == nullptr) break;
          member.type = edit::TypeSpec::stored(d->type);
          // getPreferredComponentLength: a fixed type's own length, a dynamic one's the data's.
          const int fixed = e.type_length(member.type);
          size = fixed > 0 ? fixed : d->length;
          if (fixed <= 0) member.length = d->length;
        } else {
          member.type = edit::TypeSpec::stored(0);
        }
        if (const program::Symbol* label = m.primary_symbol(a); label != nullptr) member.name = m.symbols().name(*label);
        // Data.getComment(EOL): its own, else its component definition's (DataComponent.getComment).
        std::optional<std::string> eol = m.comment_at(a, 0);
        if (!eol && unit) eol = m.component_comment_at(a);
        member.comment = eol.value_or(std::string());
        def.members.push_back(std::move(member));
        offset += size;
      }
      if (def.members.empty()) return fail(Errc::InvalidArgument, "No data type components found");
      def.name = e.unique_type_name("/", item.has("name") ? f.s("name") : std::string("struct"));
      made_path = "/" + def.name;
      if (auto r = s.step(kind, [&]() -> Result<void> {
            auto made = e.define_type(def);
            if (!made) return std::unexpected(made.error());
            structure = edit::TypeSpec::stored(*made);
            auto view = e.view_now(*made);
            if (!view) return std::unexpected(view.error());
            return room((*view)->length);
          });
          !r) {
        return r;
      }
    }
    Result<void> done = s.step(
        kind,
        [&]() -> Result<void> {
          // findExistingRefs: the references from the range, put back once the structure is made.
          std::vector<program::Reference> kept;
          for (auto it = m.references().from().lower_bound(*at); it != m.references().from().end() && it->first <= last; ++it) {
            if (it->first.space == at->space) kept.insert(kept.end(), it->second.begin(), it->second.end());
          }
          if (auto r = e.clear_code_units(*at, last, false, m); !r) return r;
          if (auto r = e.create_data(*at, *structure, m); !r) return r;
          // removeAllReferencesFrom(start, end) over the range cleared: those createData just made
          // too (a pointer member's), which the model hasn't read yet; then addReference of each kept.
          for (std::uint64_t offset = 0; at->offset + offset <= last.offset; ++offset) {
            if (auto r = e.remove_references_from(Address{at->space, at->offset + offset}); !r) return r;
          }
          for (const program::Reference& ref : kept) {
            if (auto r = e.restore_reference(ref); !r) return r;
          }
          return {};
        },
        e.commits() != first);
    if (!done) {
      if (auto r = s.abandon_steps(first); !r) return r;
      return done;
    }
    s.result = Value::object({{"type", Value::text(made_path)}});
    return {};
  }

  // create_data's `define`: the type made in a step of its own, kept only if the data has room
  // there (as Java resolves a type only once createData gets that far), then the data.
  std::optional<std::string> defined_type;
  if (kind == "create_data" && item.has("define")) {
    if (auto r = need_model(s); !r) return r;
    auto at = address("address");
    if (!at) return std::unexpected(at.error());
    const Value* define = item.get("define");
    std::optional<int> length;
    if (item.has("length")) length = f.n("length");
    std::int64_t id = 0;
    if (auto r = s.step("type_define", [&]() -> Result<void> {
          // `with`: the types the definition's members name, resolved first in the same step;
          // a member naming one finds it by what it was made as (a .conflict, maybe).
          std::map<std::string, std::int64_t> defined;
          if (const Value* with = item.get("with"); with != nullptr && with->as_list() != nullptr) {
            for (const Value& w : *with->as_list()) {
              const Value::Object wo = w.as_object() != nullptr ? *w.as_object() : Value::Object{};
              auto inner = type_definition(e, Item{"type_define", wo}, &defined);
              if (!inner) return std::unexpected(inner.error());
              auto made = e.define_type(*inner);
              if (!made) return std::unexpected(made.error());
              const Value* path = find_member(wo, "path");
              if (path != nullptr && path->as_text() != nullptr) defined[*path->as_text()] = *made;
            }
          }
          auto def = type_definition(e, Item{"type_define", define->as_object() != nullptr ? *define->as_object() : Value::Object{}}, &defined);
          if (!def) return std::unexpected(def.error());
          auto made = e.define_type(*def);
          if (!made) return std::unexpected(made.error());
          id = *made;
          return e.check_data_room(*at, edit::TypeSpec::stored(id), *s.model(), length, item.has("clear") ? clear_data_mode(f.s("clear")) : edit::ClearData::None);
        });
        !r) {
      return r;
    }
    defined_type = e.type_path(id);
    s.result = Value::text(*defined_type);
  }
  return s.step(kind, [&]() -> Result<void> {
    // A symbol op's own source, if it names one: the item's otherwise.
    const auto named_source = [&]() {
      if (!item.has("source")) return source;
      const std::string named = f.s("source");
      return named == "default"    ? e.default_source()
             : named == "analysis" ? e.analysis_source()
             : named == "ai"       ? e.ai_source()
             : named == "imported" ? e.imported_source()
                                   : e.user_source();
    };
    const auto namespace_of = [&](const char* id_key, const char* path_key) -> Result<std::int64_t> {
      if (item.has(id_key)) return f.i(id_key);
      return resolve_namespace(e, f.s(path_key));
    };
    if (kind == "create_label") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto parent = namespace_of("namespace_id", "namespace");
      if (!parent) return std::unexpected(parent.error());
      auto id = e.create_label(*at, f.s("name"), *parent, named_source());
      if (!id) return std::unexpected(id.error());
      if (f.b("pinned")) {
        if (auto r = e.set_pinned(*id, true); !r) return r;
      }
      s.result = Value::integer(*id);
      return {};
    }
    if (kind == "create_namespace") {
      auto parent = namespace_of("parent_id", "parent");
      if (!parent) return std::unexpected(parent.error());
      // Create Class (SymbolTable.createClass), or Create Namespace.
      auto id = f.b("class", false) ? e.create_class(*parent, f.s("name"), named_source()) : e.create_namespace(*parent, f.s("name"), named_source());
      if (!id) return std::unexpected(id.error());
      s.result = Value::integer(*id);
      return {};
    }
    if (kind == "symbol_source") {
      auto id = item.has("id") ? Result<std::int64_t>(f.i("id")) : symbol();
      if (!id) return std::unexpected(id.error());
      return e.set_symbol_source(*id, named_source());
    }
    if (kind == "symbol_rename_move") {
      // By its id where given: a default thunk's name is its target's, not its own.
      auto id = item.has("id") ? Result<std::int64_t>(f.i("id")) : symbol();
      if (!id) return std::unexpected(id.error());
      return e.rename_and_move_symbol(*id, f.s("new_name"), f.i("to_namespace_id"), named_source());
    }
    if (kind == "rename") {
      auto id = symbol();
      if (!id) return std::unexpected(id.error());
      return e.rename_symbol(*id, f.s("new_name"), source);
    }
    if (kind == "move") {
      auto id = symbol();
      if (!id) return std::unexpected(id.error());
      auto parent = item.has("to_namespace_id") ? Result<std::int64_t>(f.i("to_namespace_id")) : resolve_namespace(e, f.s("namespace"));
      if (!parent) return std::unexpected(parent.error());
      return e.move_symbol(*id, *parent);
    }
    if (kind == "delete") {
      auto id = symbol();
      if (!id) return std::unexpected(id.error());
      auto r = e.remove_symbol(*id);
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind == "set_primary") {
      auto id = symbol();
      if (!id) return std::unexpected(id.error());
      auto r = e.set_primary(*id);
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind == "set_primary_label") {
      auto id = symbol();
      if (!id) return std::unexpected(id.error());
      return e.set_label_primary(*id);
    }
    if (kind == "namespace_convert_class") {
      // SymbolManager.convertNamespaceToClass (the Convert to Class action): a class under a name
      // of its own in the same parent and of the namespace's source, everything moved into it, the
      // namespace gone, then the class named as it was, ANALYSIS (setName's source).
      auto id = resolve_namespace(e, f.s("path"));
      if (!id) return std::unexpected(id.error());
      if (*id == 0) return fail(Errc::InvalidArgument, "May not convert namespace to class: Global");
      const program::Symbol* ns = s.model() != nullptr ? s.model()->symbols().find(*id) : nullptr;
      if (ns == nullptr) return fail(Errc::NotFound, "no namespace " + f.s("path"));
      const program::SymbolTable& table = s.model()->symbols();
      if (ns->type == table.class_type) return {};
      if (ns->type == table.library_type) return fail(Errc::InvalidArgument, "May not convert namespace to class: " + table.shown_path(*ns));
      const std::string name = table.name(*ns);
      const int original = ns->source;
      // getSymbols(namespace): by the namespace index, so in id order.
      std::vector<std::int64_t> members;
      for (const program::Symbol& child : table.all()) {
        if (child.parent == *id) members.push_back(child.id);
      }
      std::ranges::sort(members);
      auto made = e.create_class(ns->parent, "_temp_" + std::to_string(*id), original);
      if (!made) return std::unexpected(made.error());
      for (const std::int64_t m : members) {
        if (auto r = e.move_symbol(m, *made); !r) return r;
      }
      if (auto r = e.remove_symbol(*id); !r) return std::unexpected(r.error());
      return e.rename_symbol(*made, name, e.analysis_source());
    }
    if (kind == "symbol_pin") {
      // Pin Symbol and Clear Pinned Symbol: SymbolDB.setPinned.
      auto id = symbol();
      if (!id) return std::unexpected(id.error());
      return e.set_pinned(*id, f.b("pinned", true));
    }
    if (kind == "namespace_rename" || kind == "namespace_move" || kind == "namespace_delete") {
      // A namespace has no address to be found by: its path says which.
      auto id = resolve_namespace(e, f.s("path"));
      if (!id) return std::unexpected(id.error());
      if (*id == 0) return fail(Errc::InvalidArgument, "the global namespace stays as it is");
      if (kind == "namespace_rename") return e.rename_symbol(*id, f.s("new_name"), source);
      if (kind == "namespace_move") {
        auto parent = resolve_namespace(e, f.s("to"));
        if (!parent) return std::unexpected(parent.error());
        return e.move_symbol(*id, *parent);
      }
      auto r = e.remove_symbol(*id);
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind == "comment") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      const Value* text = item.get("text");
      return e.set_comment(*at, comment_kind(f.s("kind")), text == nullptr || text->is_null() ? std::nullopt : std::optional<std::string>(f.s("text")));
    }
    if (kind == "comments_set") {
      auto given = address("address");
      if (!given) return std::unexpected(given.error());
      // SetCommentsCmd.getCodeUnit: the code unit containing the address, the primitive there in data.
      std::optional<Address> at = *given;
      if (s.model() != nullptr) {
        if (const auto unit = s.model()->defined_unit(*given)) {
          at = unit->instruction || unit->first == *given ? unit->first : s.model()->primitive_at(*given).value_or(unit->first);
        }
      }
      const std::pair<std::string_view, edit::CommentKind> kinds[] = {{"pre", edit::CommentKind::Pre},
                                                                       {"post", edit::CommentKind::Post},
                                                                       {"eol", edit::CommentKind::Eol},
                                                                       {"plate", edit::CommentKind::Plate},
                                                                       {"repeatable", edit::CommentKind::Repeatable}};
      for (const auto& [name, comment] : kinds) {
        const Value* v = item.get(name);
        if (v == nullptr) continue;
        std::optional<std::string> wanted;
        if (!v->is_null() && v->as_text() != nullptr) wanted = *v->as_text();
        auto now = e.comment(*at, comment);
        if (!now) return std::unexpected(now.error());
        if (*now == wanted) continue;  // as SetCommentsCmd compares, before the fixing up
        if (wanted && s.model() != nullptr) wanted = s.model()->fixup_comment(*wanted, *at);
        if (auto r = e.set_comment(*at, comment, std::move(wanted)); !r) return r;
      }
      return {};
    }
    if (kind == "bookmark") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      return e.set_bookmark(*at, f.s("type"), f.s("category"), f.s("comment"));
    }
    if (kind == "remove_bookmark") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto r = e.remove_bookmark(*at, f.s("type"), f.s("category"));
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind.starts_with("source_")) {
      // new SourceFile(path, type, identifier), refused as Java refuses it.
      const auto file = [&](std::string_view prefix) -> Result<program::SourceFile> {
        const std::string at(prefix);
        static constexpr std::string_view kTypes[] = {"none", "unknown", "timestamp_64", "md5", "sha1", "sha256", "sha512"};
        int type = 0;
        if (item.has(at + "id_type")) type = static_cast<int>(std::ranges::find(kTypes, f.s(at + "id_type")) - std::begin(kTypes));
        const Value::Bytes id = item.bytes(at + "identifier").value_or(Value::Bytes{});
        return program::SourceFile::make(f.s(at + "path"), type, std::string(id.begin(), id.end()));
      };
      auto source = file("");
      if (!source) return std::unexpected(source.error());
      if (kind == "source_file_add" || kind == "source_file_remove") {
        auto done = kind == "source_file_add" ? e.add_source_file(*source) : e.remove_source_file(*source);
        if (!done) return std::unexpected(done.error());
        s.result = Value::boolean(*done);
        return {};
      }
      if (kind == "source_map_transfer") {
        auto target = file("to_");
        if (!target) return std::unexpected(target.error());
        return e.transfer_source_map_entries(*source, *target);
      }
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (kind == "source_map_add") return e.add_source_map_entry(*source, f.i("line"), *at, f.i("length"));
      auto gone = e.remove_source_map_entry(*source, f.i("line"), *at, f.i("length"));
      if (!gone) return std::unexpected(gone.error());
      s.result = Value::boolean(*gone);
      return {};
    }
    if (kind == "ref_offset") {
      int ref_source = source;
      if (item.has("source")) {
        const std::string named = f.s("source");
        ref_source = named == "default" ? e.default_source() : named == "analysis" ? e.analysis_source() : named == "imported" ? e.imported_source() : e.user_source();
      }
      return from_to([&](Address from, Address to, int index) { return e.add_offset_reference(from, to, false, f.i("offset"), ref_type(), ref_source, index); });
    }
    if (kind == "ref_memory") {
      int ref_source = source;
      if (item.has("source")) {
        const std::string named = f.s("source");
        ref_source = named == "default" ? e.default_source() : named == "analysis" ? e.analysis_source() : named == "imported" ? e.imported_source() : e.user_source();
      }
      return from_to([&](Address from, Address to, int index) { return e.add_memory_reference(from, to, ref_type(), ref_source, index); });
    }
    if (kind == "ref_remove") {
      return from_to([&](Address from, Address to, int index) { return e.remove_reference(from, to, index); });
    }
    if (kind == "ref_external") {
      auto from = address("from");
      if (!from) return std::unexpected(from.error());
      std::optional<Address> location;
      if (item.has("address")) {
        auto at = address("address");
        if (!at) return std::unexpected(at.error());
        location = *at;
      }
      auto to = e.add_external_reference(*from, f.s("library"), f.s("label"), location, source, f.n("op_index"), ref_type());
      if (!to) return std::unexpected(to.error());
      s.result = Value::text(to->str());
      return {};
    }
    if (kind == "external_location") {
      std::optional<Address> location;
      if (item.has("address")) {
        auto at = address("address");
        if (!at) return std::unexpected(at.error());
        location = *at;
      }
      auto found = e.add_external_location(f.s("library"), f.s("label"), location, source);
      if (!found) return std::unexpected(found.error());
      s.result = Value::text(found->first.str());
      return {};
    }
    if (kind == "library_order") return e.set_library_ordinal(f.s("name"), static_cast<int>(f.i("ordinal")));
    if (kind == "library_remove") return e.remove_external_library(f.s("name"));
    if (kind == "external_location_edit") {
      // Edit External Location: EditExternalLocationPanel.updateExternalLocation.
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      std::optional<Address> location;
      if (item.has("location") && !f.s("location").empty()) {
        auto in = address("location");
        if (!in) return std::unexpected(in.error());
        location = *in;
      }
      std::optional<std::string> path;
      if (item.has("path")) path = f.s("path");
      std::optional<std::string> label;
      std::optional<std::vector<std::string>> namespaces;
      if (item.has("label") && !f.s("label").empty()) {
        label = f.s("label");
        // setLabel: one with a namespace delimiter is a SymbolPath, its namespaces under the library.
        if (label->find("::") != std::string::npos) {
          std::vector<std::string> parts = demangle::parse_symbol_path(*label, true);
          label = parts.back();
          parts.pop_back();
          namespaces = std::move(parts);
        }
      }
      return e.edit_external_location(*at, geryon::trim(f.s("library")), path, label, namespaces, location, source);
    }
    if (kind == "external_location_function") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto made = e.external_location_function(*at);
      if (!made) return std::unexpected(made.error());
      return {};
    }
    if (kind == "ref_symbol") {
      auto from = address("from");
      if (!from) return std::unexpected(from.error());
      auto to = address("to");
      if (!to) return std::unexpected(to.error());
      std::optional<std::string> name;
      if (item.has("name")) name = f.s("name");
      auto parent = item.has("namespace") ? resolve_namespace(e, f.s("namespace")) : Result<std::int64_t>(0);
      if (!parent) return std::unexpected(parent.error());
      return e.set_operand_label(*from, *to, f.n("op_index"), name, *parent);
    }
    if (kind == "ref_primary") {
      return from_to([&](Address from, Address to, int index) { return e.set_reference_primary(from, to, index, f.b("primary")); });
    }
    if (kind == "ref_stack" || kind == "ref_register") {
      auto from = address("from");
      if (!from) return std::unexpected(from.error());
      const int index = f.n("op_index");
      if (kind == "ref_stack") return e.add_stack_reference(*from, index, f.n("offset"), ref_type(), source);
      const program::Register* reg = p.registers().find(f.s("register"));
      if (reg == nullptr) return fail(Errc::NotFound, "no such register");
      return e.add_register_reference(*from, index, {reg->space, reg->offset}, ref_type(), source);
    }
    if (kind == "ref_clear_from") {
      auto from = address("from");
      if (!from) return std::unexpected(from.error());
      return e.remove_references_from(*from);
    }
    if (kind == "function_create") {
      auto entry = address("entry");
      if (!entry) return std::unexpected(entry.error());
      auto last = address("last");
      if (!last) return std::unexpected(last.error());
      // createThunkFunction with `thunk_of`: the function there, an external one's location too.
      std::optional<std::int64_t> thunked;
      if (item.has("thunk_of")) {
        auto to = address("thunk_of");
        if (!to) return std::unexpected(to.error());
        auto other = e.function_at(*to);
        if (!other) return std::unexpected(other.error());
        if (!other->has_value()) return fail(Errc::NotFound, "no function at " + to->str());
        thunked = **other;
      }
      auto made = e.create_function(*entry, {{*entry, *last}}, f.s("name"), item.has("namespace_id") ? f.i("namespace_id") : 0, source, thunked);
      if (!made) return std::unexpected(made.error());
      return {};
    }
    if (kind == "function_remove") {
      auto entry = address("entry");
      if (!entry) return std::unexpected(entry.error());
      auto gone = e.remove_function(*entry);
      if (!gone) return std::unexpected(gone.error());
      return {};
    }
    if (kind == "function_return") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      auto type = parse_type("type");
      if (!type) return std::unexpected(type.error());
      return e.set_return_type(*id, *type, source);
    }
    if (kind == "function_create_body") {
      auto entry = address("entry");
      if (!entry) return std::unexpected(entry.error());
      if (auto r = need_model(s); !r) return r;
      program::AddressSet body;
      if (const Value* list = item.get("body"); list != nullptr && list->as_list() != nullptr) {
        for (const Value& v : *list->as_list()) {
          const Value* first = v.find("address");
          const Value* last = v.find("end");
          if (first == nullptr || last == nullptr || first->as_text() == nullptr || last->as_text() == nullptr) return fail(Errc::InvalidArgument, "a range needs its address and end");
          auto a = parse_address(p, *first->as_text());
          if (!a) return std::unexpected(a.error());
          auto b = parse_address(p, *last->as_text());
          if (!b) return std::unexpected(b.error());
          body.add(*a, *b);
        }
      }
      // handleExistingFunction, before anything else (no resolveThunk on the way): one of more than
      // an address stays as it is; one of an address, a placeholder, is fixed up (fixupFunctionBody),
      // and the item fails if that changes nothing.
      if (const program::Function* existing = s.model()->function_at(*entry)) {
        std::uint64_t size = 0;
        for (const auto& [first, last] : existing->body) size += last.offset - first.offset + 1;
        if (size > 1) {  // recreateFunction false: as it is, with no resolveThunk
          s.result = Value{};
          return {};
        }
        auto fixed = analysis::fixup_function_body_in_step(e, *s.model(), *entry);
        if (!fixed) return std::unexpected(fixed.error());
        if (!*fixed) return fail(Errc::InvalidArgument, "Unable to create function at " + program::ghidra_address_string(*entry));
        s.result = Value{};
        return {};
      }
      // resolveThunk comes first, a computed target's flow placing what it references.
      if (auto r = analysis::prepare_thunk_in_step(e, *s.model(), *entry); !r) return r;
      auto made = e.create_function_with_body(*entry, body, *s.model());
      if (!made) return std::unexpected(made.error());
      s.result = *made ? Value::integer(**made) : Value{};
      return {};
    }
    if (kind == "function_frame") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      if (item.has("local_size")) {
        if (auto r = e.set_local_size(*id, f.n("local_size")); !r) return r;
      }
      if (item.has("return_offset")) {
        if (auto r = e.set_return_offset(*id, f.n("return_offset")); !r) return r;
      }
      return {};
    }
    if (kind == "function_create_at") {
      auto entry = address("entry");
      if (!entry) return std::unexpected(entry.error());
      if (auto r = need_model(s); !r) return r;
      auto made = analysis::create_function_in_step(e, *s.model(), *entry);
      if (!made) return std::unexpected(made.error());
      return {};
    }
    if (kind == "disassemble" || kind == "clear" || kind == "create_data") {
      if (auto r = need_model(s); !r) return r;
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (kind == "disassemble") {
        program::AddressSet restricted;
        if (item.has("end")) {
          auto end = address("end");
          if (!end) return std::unexpected(end.error());
          restricted.add(*at, *end);
        }
        if (const Value* within = item.get("within"); within != nullptr && within->as_list() != nullptr) {
          for (const Value& v : *within->as_list()) {
            const Value* first = v.find("address");
            const Value* last = v.find("end");
            if (first == nullptr || last == nullptr || first->as_text() == nullptr || last->as_text() == nullptr) return fail(Errc::InvalidArgument, "a range needs its address and end");
            auto a = parse_address(p, *first->as_text());
            if (!a) return std::unexpected(a.error());
            auto b = parse_address(p, *last->as_text());
            if (!b) return std::unexpected(b.error());
            restricted.add(*a, *b);
          }
        }
        const bool restrict = item.has("end") || item.has("within");
        edit::DisassembleOptions options;
        options.restricted = restrict ? &restricted : nullptr;
        options.follow = f.b("follow", true);
        Result<program::AddressSet> done = program::AddressSet{};
        if (!f.b("sweep", false) || !restrict) {
          done = e.disassemble(*at, *s.model(), options);
        } else {
          // Disassembler.disassemble(startSet, …): each range of the set swept, a start at each
          // aligned address no code unit holds yet (Disassemble Static's, DisassembleCommand(set,
          // set, false)).
          listing::ListingModel& m = *s.model();
          const int alignment = std::max(1, m.instruction_reader().alignment());
          program::AddressSet made;
          for (const auto& [first, last] : restricted.ranges()) {
            if (made.contains(first, last)) continue;
            program::AddressSet todo;
            todo.add(first, last);
            while (!todo.empty()) {
              const Address next = todo.first();
              if (const auto done_range = made.range_from(next); done_range && made.contains(next)) {
                todo.remove(done_range->first, done_range->last);
                continue;
              }
              todo.remove(next, next);
              if (next.offset % static_cast<std::uint64_t>(alignment) != 0) continue;
              // getUndefinedDataAt: nothing there, as the model has it or as this sweep made it.
              const auto unit = m.defined_unit(next);
              if (unit || m.program().block_at(next) == nullptr) {
                // getUndefinedRanges: what's left of the set that no code unit holds.
                if (unit) todo.remove(unit->first, unit->last);
                for (const auto& [a, b] : todo.ranges()) {
                  for (const auto& u : m.defined_units(a, b)) todo.remove(u.first, u.last);
                }
                todo.remove(made);
                continue;
              }
              auto here = e.disassemble(next, m, options);
              if (!here) return std::unexpected(here.error());
              todo.remove(*here);
              made.add(*here);
            }
          }
          done = made;
        }
        if (!done) return std::unexpected(done.error());
        // What it made, as [first, last] ranges.
        Value::List ranges;
        for (const auto& [first, last] : done->ranges()) ranges.push_back(Value::list({Value::text(first.str()), Value::text(last.str())}));
        s.result = Value::list(std::move(ranges));
        return {};
      }
      if (kind == "clear") {
        auto last = address("end");
        if (!last) return std::unexpected(last.error());
        return e.clear_code_units(*at, *last, false, *s.model());
      }
      auto type = defined_type ? e.parse_type(*defined_type) : item.has("from") ? type_from(e, s.archives, f.s("from"), f.s("type")) : parse_type("type");
      if (!type) return std::unexpected(type.error());
      std::optional<int> length;
      if (item.has("length")) length = f.n("length");
      if (item.has("clear")) {
        return e.apply_data(*at, *type, *s.model(), clear_data_mode(f.s("clear")), length);
      }
      return e.create_data(*at, *type, *s.model(), false, length);
    }
    if (kind == "clear_options" || kind == "color_set") {
      auto first = address("address");
      if (!first) return std::unexpected(first.error());
      auto last = address("end");
      if (!last) return std::unexpected(last.error());
      program::AddressSet view;
      view.add(*first, *last);
      if (kind == "color_set") return e.set_color(view, item.has("rgba") ? std::optional(static_cast<std::int32_t>(f.i("rgba"))) : std::nullopt);
      if (auto r = need_model(s); !r) return r;
      const Value* wanted = item.get("options");
      const auto on = [&](std::string_view name) {
        const Value* v = wanted != nullptr ? wanted->find(name) : nullptr;
        return v != nullptr && v->as_bool() != nullptr && *v->as_bool();
      };
      edit::ClearOptions options;
      options.instructions = on("instructions");
      options.data = on("data");
      options.symbols = on("symbols");
      options.comments = on("comments");
      options.properties = on("properties");
      options.functions = on("functions");
      options.registers = on("registers");
      options.equates = on("equates");
      options.user_references = on("user_references");
      options.analysis_references = on("analysis_references");
      options.import_references = on("import_references");
      options.default_references = on("default_references");
      options.bookmarks = on("bookmarks");
      return e.clear(view, options, *s.model());
    }
    if (kind == "prop_map_remove") {
      auto gone = e.remove_property_map(f.s("map"));
      if (!gone) return std::unexpected(gone.error());
      return {};
    }
    if (kind == "prop_remove_range") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto end = address("end");
      if (!end) return std::unexpected(end.error());
      return e.remove_property_range(f.s("map"), *at, *end);
    }
    if (kind == "prop_set" || kind == "prop_remove") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      const std::string map = f.s("map");
      if (kind == "prop_remove") {
        auto gone = e.remove_property(*at, map);
        if (!gone) return std::unexpected(gone.error());
        return {};
      }
      program::PropertyValue value;
      value.map = map;
      const std::string type = f.s("kind");
      value.kind = type == "int" ? program::PropertyValue::Int : type == "long" ? program::PropertyValue::Long : type == "string" ? program::PropertyValue::String : program::PropertyValue::Void;
      if (value.kind == program::PropertyValue::String) {
        if (!item.text("value")) return fail(Errc::InvalidArgument, "a string property needs text");
        value.text = f.s("value");
      }
      if (value.kind == program::PropertyValue::Int || value.kind == program::PropertyValue::Long) {
        if (!item.integer("value")) return fail(Errc::InvalidArgument, "a number property needs an integer");
        value.number = f.i("value");
      }
      return e.set_property(*at, value);
    }
    if (kind == "provenance_set") {
      // The record merges into what the address has: other items' records stay.
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto now = e.property(*at, program::kProvenanceMap);
      if (!now) return std::unexpected(now.error());
      if (*now && (*now)->kind != program::PropertyValue::String) return fail(Errc::InvalidArgument, "the program's Geryon Provenance map doesn't hold text");
      program::ProvenanceRecords::AtAddress records;
      if (*now) records = program::ProvenanceRecords::parse_row((*now)->text).value_or(program::ProvenanceRecords::AtAddress{});
      std::string about = f.s("about");
      if (about.empty()) return fail(Errc::InvalidArgument, "a provenance record is about something");
      // A variable named, not by its storage ("var:@size_word"): a decompiler's variable has no
      // storage of its own until the step before stored it.
      if (about.starts_with("var:@") || about.starts_with("vartype:@")) {
        if (s.model() == nullptr) return fail(Errc::InvalidArgument, "a variable's record is found by its name in the program's listing model, which isn't there");
        auto resolved = listing::resolve_about(*s.model(), *at, about);
        if (!resolved) return fail(Errc::NotFound, "the function at " + at->str() + " has no stored variable for " + about);
        about = std::move(*resolved);
      }
      const Value* given = item.get("record");
      if (given == nullptr || given->as_text() == nullptr) {
        records.erase(about);
      } else {
        auto record = program::ProvenanceRecord::from_json(*given->as_text());
        if (!record) return fail(Errc::InvalidArgument, "a provenance record is a JSON object");
        // An AI's record with no hash is of the item as it is now: as the items before it left
        // it, however the program writes it (a signature's spacing).
        if (record->ai && record->hash.empty()) {
          if (s.model() == nullptr) return fail(Errc::InvalidArgument, "a record's hash is worked out from the program's listing model, which isn't there");
          const std::optional<std::string> now = listing::provenance_content(*s.model(), *at, about);
          if (!now) return fail(Errc::NotFound, "there's no " + about + " at " + at->str() + " for a record to be of");
          record->hash = program::content_hash(*now);
        }
        records[about] = std::move(*record);
      }
      if (records.empty()) {
        if (!*now) return {};
        auto gone = e.remove_property(*at, program::kProvenanceMap);
        if (!gone) return std::unexpected(gone.error());
        return {};
      }
      program::PropertyValue value;
      value.map = std::string(program::kProvenanceMap);
      value.kind = program::PropertyValue::String;
      value.text = program::ProvenanceRecords::write_row(records);
      return e.set_property(*at, value);
    }
    if (kind == "call_override" || kind == "call_override_remove") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      auto callsite = address("callsite");
      if (!callsite) return std::unexpected(callsite.error());
      if (kind == "call_override_remove") {
        auto gone = e.remove_call_override(*id, *callsite);
        if (!gone) return std::unexpected(gone.error());
        return {};
      }
      edit::FunctionEdit signature;
      if (auto r = e.parse_signature(signature, f.s("text")); !r) return r;
      return e.write_call_override(*id, *callsite, signature);
    }
    if (kind == "block_move") {
      auto to = address("to");
      if (!to) return std::unexpected(to.error());
      if (auto r = need_model(s); !r) return r;
      return e.move_block(f.s("name"), *to, *s.model());
    }
    if (kind == "function_thunk") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      std::optional<std::int64_t> target;
      if (item.has("to")) {
        auto to = address("to");
        if (!to) return std::unexpected(to.error());
        auto other = e.function_at(*to);
        if (!other) return std::unexpected(other.error());
        if (!other->has_value()) return fail(Errc::NotFound, "no function");
        target = **other;
      }
      return e.set_thunked_function(*id, target);
    }
    if (kind == "data_format") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (auto r = need_model(s); !r) return r;
      const auto unit = s.model()->data_unit(*at, {});
      if (!unit) return fail(Errc::NotFound, "no data there");
      // Data.setLong: a key the data's type doesn't offer is "Ignored unrecognized setting".
      if (!item.has("format")) return e.set_data_setting(unit->settings_address, "format", std::nullopt);
      if (!offers_setting(e.types(), unit->type, "format")) return {};
      return e.set_data_setting(unit->settings_address, "format", std::optional(f.i("format")));
    }
    if (kind == "register_value") {
      auto first = address("address");
      if (!first) return std::unexpected(first.error());
      auto last = address("end");
      if (!last) return std::unexpected(last.error());
      if (const auto bits = item.bytes("bits")) return e.set_register_bits(f.s("register"), *first, *last, *bits);
      std::optional<std::uint64_t> value;
      if (item.has("value")) value = static_cast<std::uint64_t>(f.i("value"));
      return e.set_register_value(f.s("register"), *first, *last, value);
    }
    if (kind == "data_setting") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (auto r = need_model(s); !r) return r;
      // The data there, or its component by path; its settings where getDataSettingsAddress puts
      // them (an array element's at the outermost array).
      std::vector<int> path;
      if (const Value* list = item.get("path"); list != nullptr && list->as_list() != nullptr) {
        for (const Value& v : *list->as_list()) path.push_back(static_cast<int>(v.as_int().value_or(0)));
      }
      const auto unit = s.model()->data_unit(*at, path);
      if (!unit) return fail(Errc::NotFound, "no data there");
      const std::string name = f.s("name");
      if (!item.has("value")) return e.set_data_setting_value(unit->settings_address, name, std::nullopt);
      // checkSetting: a key the type doesn't offer is ignored; a TypeDef one is stored all the same.
      if (!offers_setting(e.types(), unit->type, name)) return {};
      const Value* v = item.get("value");
      std::variant<std::int64_t, std::string> value = std::int64_t{0};
      if (v->as_text() != nullptr) {
        value = *v->as_text();
      } else {
        value = v->as_int() ? *v->as_int() : static_cast<std::int64_t>(v->as_uint().value_or(0));
      }
      return e.set_data_setting_value(unit->settings_address, name, value);
    }
    if (kind == "string_translate" || kind == "string_translation_shown") {
      // Translate Strings: a string's translation set, cleared or shown.
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (auto r = need_model(s); !r) return r;
      std::vector<int> path;
      if (const Value* list = item.get("path"); list != nullptr && list->as_list() != nullptr) {
        for (const Value& v : *list->as_list()) path.push_back(static_cast<int>(v.as_int().value_or(0)));
      }
      const auto unit = s.model()->data_unit(*at, path);
      if (!unit) return fail(Errc::NotFound, "no data there");
      // StringDataInstance.isString: Data.hasStringValue.
      if (!program::string_data(s.model()->program(), s.model()->types(), s.model()->data_settings(), listing::ListingModel::defined_data_of(*unit)).has_string_value) {
        return fail(Errc::InvalidArgument, "not a string");
      }
      if (kind == "string_translation_shown") return e.show_translation(unit->settings_address, f.b("shown", true));
      std::optional<std::string> text;
      if (item.text("translation")) text = f.s("translation");
      return e.set_translation(unit->address, unit->settings_address, text);
    }
    if (kind == "create_data_in_structure") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (auto r = need_model(s); !r) return r;
      std::vector<int> path;
      if (const Value* list = item.get("path"); list != nullptr && list->as_list() != nullptr) {
        for (const Value& v : *list->as_list()) path.push_back(static_cast<int>(v.as_int().value_or(0)));
      }
      auto type = parse_type("type");
      if (!type) return std::unexpected(type.error());
      const std::optional<int> length = item.has("length") ? std::optional<int>(static_cast<int>(f.i("length"))) : std::nullopt;
      return e.create_data_in_structure(*at, path, *type, *s.model(), length, item.has("stack_pointers") && f.b("stack_pointers"));
    }
    if (kind == "struct_component_replace") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto type = parse_type("type");
      if (!type) return std::unexpected(type.error());
      std::optional<std::string> name, comment;
      if (item.has("name")) name = f.s("name");
      if (item.has("comment")) comment = f.s("comment");
      return e.replace_component(*at, *type, name, comment);
    }
    if (kind == "data_endian") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      return e.set_endian(*at, f.b("big"));
    }
    if (kind == "fall_through_clear") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      return e.clear_fall_through_override(*at);
    }
    if (kind == "flow_override" || kind == "fall_through" || kind == "length_override") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (auto r = need_model(s); !r) return r;
      if (kind == "flow_override") return e.set_flow_override(*at, f.n("override"), *s.model());
      if (kind == "length_override") return e.set_length_override(*at, f.n("length"), *s.model());
      std::optional<Address> to;
      if (item.has("to")) {
        auto target = address("to");
        if (!target) return std::unexpected(target.error());
        to = *target;
      }
      return e.set_fall_through(*at, to, *s.model());
    }
    if (kind == "write_bytes") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (auto r = need_model(s); !r) return r;
      const Value::Bytes hex = item.bytes("hex").value_or(Value::Bytes{});
      std::vector<std::byte> bytes;
      bytes.reserve(hex.size());
      for (const std::uint8_t b : hex) bytes.push_back(static_cast<std::byte>(b));
      return e.write_bytes(*at, bytes, *s.model());
    }
    if (kind == "patch") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (auto r = need_model(s); !r) return r;
      const Value::Bytes hex = item.bytes("hex").value_or(Value::Bytes{});
      std::vector<std::byte> bytes;
      bytes.reserve(hex.size());
      for (const std::uint8_t b : hex) bytes.push_back(static_cast<std::byte>(b));
      edit::PatchOptions options;
      const std::string code = item.text_or("code", "redisassemble");
      options.code = code == "assembler" ? edit::PatchOptions::Code::Assembler : code == "refuse" ? edit::PatchOptions::Code::Refuse : edit::PatchOptions::Code::Redisassemble;
      options.record = !item.has("record") || f.b("record");
      options.note = item.text_or("note", "");
      options.source = item.text_or("source", item.source == Source::Ai ? "ai" : item.source == Source::Analysis ? "analysis" : "user");
      options.ai = options.source == "ai";
      auto done = e.patch(*at, bytes, *s.model(), options);
      if (!done) return std::unexpected(done.error());
      return {};
    }
    if (kind == "value_set") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      if (auto r = need_model(s); !r) return r;
      listing::ListingModel& model = *s.model();
      Address top = *at;
      std::vector<int> path;
      if (const Value* list = item.get("path"); list != nullptr && list->as_list() != nullptr) {
        for (const Value& v : *list->as_list()) path.push_back(static_cast<int>(v.as_int().value_or(0)));
      } else if (const auto held = model.primitive_path_at(*at)) {
        top = held->first;
        path = held->second;
      }
      const auto unit = model.data_unit(top, path);
      if (!unit) return fail(Errc::NotFound, "There's no data at " + program::ghidra_address_string(*at));
      const std::string text = f.s("text");
      auto encoded = program::encode_value(model.program(), model.types(), model.data_settings(), listing::ListingModel::defined_data_of(*unit), text);
      if (!encoded) return std::unexpected(encoded.error());
      std::vector<std::byte> bytes;
      bytes.reserve(encoded->size());
      for (const std::uint8_t b : *encoded) bytes.push_back(static_cast<std::byte>(b));
      edit::PatchOptions options;
      options.record = !item.has("record") || f.b("record");
      options.note = item.text_or("note", "Value: " + text);
      options.source = item.text_or("source", item.source == Source::Ai ? "ai" : item.source == Source::Analysis ? "analysis" : "user");
      options.ai = options.source == "ai";
      auto done = e.edit_value(unit->address, unit->length, unit->type, !path.empty(), bytes, model, options);
      if (!done) return std::unexpected(done.error());
      return {};
    }
    if (kind == "block_create") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      std::optional<std::uint8_t> fill;
      if (item.has("fill")) fill = static_cast<std::uint8_t>(f.i("fill"));
      return e.create_block(f.s("name"), *at, f.u("length"), fill, f.b("overlay"));
    }
    if (kind == "block_create_mapped") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto mapped = address("mapped");
      if (!mapped) return std::unexpected(mapped.error());
      return e.create_mapped_block(f.s("name"), *at, f.u("length"), *mapped, f.b("bits"), f.b("overlay"));
    }
    if (kind == "block_set") {
      std::optional<std::string> name, comment, source;
      std::optional<std::uint8_t> flags;
      if (item.has("new_name")) name = f.s("new_name");
      if (item.has("comment")) comment = f.s("comment");
      if (item.has("source")) source = f.s("source");
      if (item.has("flags")) flags = static_cast<std::uint8_t>(f.i("flags"));
      return e.set_block(f.s("name"), name, comment, flags, source);
    }
    if (kind == "block_set_at") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      std::optional<std::string> name, comment, source;
      std::optional<std::uint8_t> flags;
      if (item.has("name")) name = f.s("name");
      if (item.has("comment")) comment = f.s("comment");
      if (item.has("source")) source = f.s("source");
      if (item.has("flags")) flags = static_cast<std::uint8_t>(f.i("flags"));
      return e.set_block_at(*at, name, comment, flags, source);
    }
    if (kind == "block_split") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      return e.split_block(f.s("name"), *at);
    }
    if (kind == "block_join") return e.join_blocks(f.s("name"), f.s("other"));
    if (kind == "block_join_at") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto other = address("other");
      if (!other) return std::unexpected(other.error());
      return e.join_blocks_at(*at, *other);
    }
    if (kind == "fragment_join") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto other = address("other");
      if (!other) return std::unexpected(other.error());
      return e.join_fragments(*at, *other);
    }
    if (kind == "fragment_move") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto end = address("end");
      if (!end) return std::unexpected(end.error());
      return e.move_to_fragment(f.s("name"), *at, *end);
    }
    const auto optional_text = [&](const char* name) { return item.has(name) ? std::optional<std::string>(f.s(name)) : std::nullopt; };
    if (kind == "fragment_move_into") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto end = address("end");
      if (!end) return std::unexpected(end.error());
      return e.move_into_fragment(f.s("name"), *at, *end, optional_text("tree"));
    }
    if (kind == "module_create") return e.create_tree_module(f.s("name"), optional_text("parent"), optional_text("tree"));
    if (kind == "group_link") return e.link_tree_group(f.s("name"), optional_text("parent"), optional_text("tree"));
    if (kind == "fragment_create") return e.create_fragment_in(f.s("name"), optional_text("module"), optional_text("tree"));
    if (kind == "group_rename") return e.rename_tree_group(f.s("name"), f.s("new_name"), optional_text("tree"));
    if (kind == "group_reparent") return e.reparent_tree_group(f.s("name"), optional_text("from"), optional_text("to"), optional_text("tree"));
    if (kind == "group_remove") return e.remove_tree_child(f.s("name"), optional_text("parent"), optional_text("tree"));
    if (kind == "group_comment") return e.set_tree_group_comment(f.s("name"), optional_text("comment"), optional_text("tree"));
    if (kind == "group_move") return e.move_tree_child(f.s("name"), static_cast<int>(f.i("index")), optional_text("parent"), optional_text("tree"));
    if (kind == "group_merge") return e.merge_tree_module(f.s("name"), optional_text("parent"), optional_text("tree"));
    if (kind == "tree_rename") return e.rename_tree(f.s("name"), f.s("new_name"));
    if (kind == "tree_remove") {
      auto r = e.remove_tree(f.s("name"));
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind == "tree_create") {
      auto r = e.create_tree(f.s("name"), item.has("if_none") && f.b("if_none"));
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind == "block_remove") {
      if (auto r = need_model(s); !r) return r;
      return e.remove_block(f.s("name"), *s.model());
    }
    if (kind == "equate_set") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      const std::int64_t value = f.i("value");
      std::uint64_t hash = f.u("hash");
      if (!item.has("hash") && s.model() != nullptr && s.model()->is_instruction(*at)) {  // EquateDB.addReference
        if (auto pcode = s.model()->pcode_ops(*at, true)) hash = decomp::single_constant_hash(*pcode, *at, value);
      }
      return e.set_equate(*at, f.n("op_index"), value, f.s("name"), hash);
    }
    if (kind == "equate_clear") {
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto gone = e.remove_equate_reference(*at, f.n("op_index"));
      if (!gone) return std::unexpected(gone.error());
      return {};
    }
    if (kind == "equate_remove") {
      auto gone = e.remove_equate(f.s("name"));
      if (!gone) return std::unexpected(gone.error());
      return {};
    }
    if (kind == "equate_rename") return e.rename_equate(f.s("name"), f.s("new_name"));
    if (kind == "equate_apply_enum") {
      // Apply Enum: the enum by its path in the program's types.
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      auto end = item.has("end") ? address("end") : at;
      if (!end) return std::unexpected(end.error());
      const program::DataTypeRecord* r = e.types().listed_named(f.s("type"));
      if (r == nullptr || r->kind != program::TypeKind::Enum) return fail(Errc::NotFound, "no enum " + f.s("type"));
      if (auto r2 = need_model(s); !r2) return r2;
      auto applied = e.apply_enum(r->id, {{*at, *end}}, f.b("sub_operands", false), *s.model());
      if (!applied) return std::unexpected(applied.error());
      s.result = Value::integer(*applied);
      return {};
    }
    if (kind.starts_with("high_")) {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      auto entry = address("entry");
      if (!entry) return std::unexpected(entry.error());
      // high_apply's type: another program's (`from`), read where it names it and resolved here
      // with the default handler, through a DataTypeCleaner where it's a skeleton; or one of this
      // program's.
      std::optional<edit::TypeSpec> applied_type;
      if (kind == "high_apply" && item.has("type")) {
        if (item.has("from")) {
          const listing::ListingModel* from = s.archives.programs ? s.archives.programs(f.s("from")) : nullptr;
          if (from == nullptr) return fail(Errc::NotFound, "no open program " + f.s("from"));
          const edit::CaptureSource other{from->program().profile(), from->symbols(), from->functions(), from->types()};
          std::map<std::int64_t, edit::DataTypePtr> made;
          auto foreign = edit::path_type(other, f.s("type"), made);
          Result<std::int64_t> resolved = fail(Errc::Internal, "");
          if (!foreign) {
            resolved = std::unexpected(foreign.error());
          } else if (item.has("skeleton") && f.b("skeleton")) {
            edit::Editor::Cleaner cleaner(e);
            auto clean = cleaner.clean(*foreign);
            resolved = clean ? (*clean == nullptr || (*clean)->kind == edit::DataType::Kind::Default ? Result<std::int64_t>(0) : e.resolve(*clean, edit::ConflictHandler::Default)) : std::unexpected(clean.error());
          } else {
            resolved = *foreign == nullptr || (*foreign)->kind == edit::DataType::Kind::Default ? Result<std::int64_t>(0) : e.resolve(*foreign, edit::ConflictHandler::Default);
          }
          edit::release_archive_types(made);
          if (!resolved) return std::unexpected(resolved.error());
          applied_type = edit::TypeSpec::stored(*resolved);
        } else {
          auto parsed = parse_type("type");
          if (!parsed) return std::unexpected(parsed.error());
          applied_type = *parsed;
        }
      }
      // The decompile the item brought, of the function as it is where nothing has changed since
      // it was made (whoever applies it sees to that); else one made now.
      Result<decomp::DecodedFunction> high = fail(Errc::InvalidArgument, "decompiler ops need a decompiler");
      if (const Value* brought = item.get("decompiled"); brought != nullptr && brought->as_bytes() != nullptr) {
        const decomp::Ids ids(p.profile());
        const Value::Bytes& bytes = *brought->as_bytes();
        high = decomp::decode_function(ids, p.addresses(), std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
      } else if (t.decompile) {
        high = t.decompile(*entry);
      }
      if (!high) return std::unexpected(high.error());
      const std::optional<std::string> applied_name = kind == "high_apply" && item.has("new_name") ? std::optional(f.s("new_name")) : std::nullopt;
      if (kind == "high_apply" && item.has("global")) {
        // A global (HighCodeSymbol): updateDBVariable's setGlobalDataType, and the name as
        // ApplyGlobalNameFromMatchedTokensAction's RenameLabelCmd gives it, its namespace kept.
        // Only a global the decompile has: one an earlier change took out of the C (a pointer
        // retyped, say) has no token to apply to.
        if (auto r = need_model(s); !r) return r;
        auto at = address("global");
        if (!at) return std::unexpected(at.error());
        if (!high->tree || decomp::global_variable_at(*high->tree, *at) < 0) return fail(Errc::NotFound, "the decompiler has no global at " + at->str());
        if (applied_type) {
          // setGlobalDataType: data there of an equivalent type stays as it is.
          bool same = false;
          const program::DefinedData* d = s.model()->defined_data_containing(*at);
          if (d != nullptr && d->address == *at && applied_type->kind == edit::TypeSpec::Kind::Stored) {
            same = d->type == applied_type->id;
            if (!same && applied_type->id > 0) {
              auto view = e.view_now(applied_type->id);
              if (!view) return std::unexpected(view.error());
              auto eq = e.equivalent(d->type, *view);
              if (!eq) return std::unexpected(eq.error());
              same = *eq;
            }
          }
          if (!same) {
            if (auto r = e.apply_data(*at, *applied_type, *s.model(), edit::ClearData::Space, std::nullopt); !r) return r;
          }
        }
        if (applied_name) {
          // A function there is a HighFunctionShellSymbol, not a HighCodeSymbol: no code symbol.
          const bool shell = s.model()->function_at(*at) != nullptr;
          const program::Symbol* primary = shell ? nullptr : s.model()->primary_symbol(*at);
          if (primary != nullptr) return e.rename_symbol(primary->id, *applied_name, source);
          // getPrimarySymbol's dynamic symbol, where the address is referenced but has no label:
          // its own name again changes nothing, and another becomes a stored primary label of the
          // global namespace (convertDynamicSymbol), its history an ADD.
          if (shell || !s.model()->has_dynamic_symbol(*at)) return fail(Errc::NotFound, "Failed to find memory storage for target global");
          if (*applied_name == s.model()->dynamic_name(*at)) return {};
          if (source == e.default_source()) return fail(Errc::InvalidArgument, "Can't rename dynamic symbol '" + s.model()->dynamic_name(*at) + "' and set its new source to DEFAULT.");
          auto made = e.create_label(*at, *applied_name, 0, source);
          if (!made) return std::unexpected(made.error());
          return {};
        }
        return {};
      }
      if (kind == "high_commit_params") return e.commit_high_parameters(*id, *high);
      if (kind == "high_commit_locals") return e.commit_high_locals(*id, *high, source);
      const std::vector<const decomp::HighSymbol*> symbols = sorted_symbols(*high);
      if (std::getenv("GERYON_TRACE_HIGH") != nullptr) {  // what each side had to pick from
        std::fprintf(stderr, "TRACE %lld\n", static_cast<long long>(item.n.value_or(-1)));
        for (const decomp::CLine& line : high->lines) {
          std::string text;
          for (const decomp::CToken& token : line.tokens) text += token.text;
          std::fprintf(stderr, "%s\n", text.c_str());
        }
        for (const decomp::HighSymbol* sym : symbols) std::fprintf(stderr, "TRACE %s %s\n", sym->name.c_str(), program::serialize_storage(sym->storage).c_str());
      }
      if (symbols.empty()) return fail(Errc::NotFound, "no variables");
      const decomp::HighSymbol* by_name = nullptr;
      if (item.has("storage")) {
        // Where the database would keep it, as it may have been renamed since (the decompiler's
        // own names number its variables, and a name given to one numbers the rest again): by its
        // name where that's still in its storage, else by its storage and first use, else by its
        // name.
        const std::string storage = f.s("storage");
        std::optional<program::Address> first_use;
        if (item.has("first_use")) {
          auto at = address("first_use");
          if (!at) return std::unexpected(at.error());
          first_use = *at;
        }
        const std::string wanted = item.has("name") ? f.s("name") : std::string();
        const auto kept = [&](const decomp::HighSymbol* sym) { return program::serialize_storage(sym->storage) == storage; };
        auto found = std::ranges::find_if(symbols, [&](const decomp::HighSymbol* sym) { return sym->name == wanted && kept(sym); });
        if (found == symbols.end()) found = std::ranges::find_if(symbols, [&](const decomp::HighSymbol* sym) { return kept(sym) && (!first_use || sym->first_use == first_use); });
        if (found != symbols.end()) by_name = *found;
      }
      if (by_name == nullptr && item.has("name")) {
        const std::string wanted = f.s("name");
        const auto found = std::ranges::find_if(symbols, [&](const decomp::HighSymbol* sym) { return sym->name == wanted; });
        if (found == symbols.end()) return fail(Errc::NotFound, "the decompiler has no variable " + wanted);
        by_name = *found;
      } else if (by_name == nullptr && !item.has("pick")) {
        return fail(Errc::InvalidArgument, "a decompiler variable is given by its name, or as a pick");
      }
      const decomp::HighSymbol& chosen = by_name != nullptr ? *by_name : *symbols[f.u("pick") % symbols.size()];
      int spot = -1;
      if (const int merged = decomp::symbol_variable(*high->tree, chosen.id); merged >= 0) {
        const std::vector<int>& instances = high->tree->variables[static_cast<std::size_t>(merged)].instances;
        if (!instances.empty()) spot = instances.back();
      }
      if (kind == "high_apply") return e.update_db_variable(*id, *high, chosen, applied_name, applied_type, source);
      if (kind == "high_rename") return e.rename_high_variable(*id, *high, chosen, spot, f.s("new_name"), source);
      if (kind == "high_isolate") return e.isolate_high_variable(*id, *high, chosen, spot, f.s("new_name"), source);
      auto type = parse_type("type");
      if (!type) return std::unexpected(type.error());
      return e.retype_high_variable(*id, *high, chosen, spot, *type);
    }
    if (kind == "function_prototype") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      auto outcome = e.apply_prototype(*id, f.s("text"), source);
      if (!outcome) return std::unexpected(outcome.error());
      using Kind = edit::Editor::PrototypeOutcome::Kind;
      const std::string_view what = outcome->kind == Kind::Applied ? "applied" : outcome->kind == Kind::Unparsed ? "unparsed" : "failed";
      s.result = Value::object({{"outcome", Value::text(std::string(what))}, {"unsupported", Value::boolean(outcome->unsupported)}, {"message", Value::text(outcome->message)}});
      return {};
    }
    if (kind == "signature") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      auto edit = e.function_edit(*id);
      if (!edit) return std::unexpected(edit.error());
      if (auto r = e.parse_signature(*edit, f.s("text")); !r) return r;
      return e.apply_function_edit(*id, *edit);
    }
    if (kind == "function_apply") {
      // Function Comparison's Apply (FunctionUtility): the other function, of the open program
      // `from` names, or of this one.
      auto id = function();
      if (!id) return std::unexpected(id.error());
      const listing::ListingModel* from = s.model();
      if (item.has("from")) {
        from = s.archives.programs ? s.archives.programs(f.s("from")) : nullptr;
        if (from == nullptr) return fail(Errc::NotFound, "no open program " + f.s("from"));
      }
      if (from == nullptr) return fail(Errc::InvalidArgument, "function_apply needs the program's listing model, or `from`");
      auto at = parse_address(from->program(), f.s("other"));
      if (!at) return std::unexpected(at.error());
      const program::Function* other = from->function_at(*at);
      if (other == nullptr) return fail(Errc::NotFound, "no function at " + at->str() + " in " + from->program().name());
      const edit::Editor::ApplySource source{*from, *other};
      const std::string what = f.s("what");
      if (what == "name") return e.apply_function_name(*id, source);
      return e.apply_function_signature(*id, source, what == "signature");
    }
    if (kind == "function_flag") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      const std::string flag = f.s("flag");
      const bool on = f.b("on");
      if (flag == "varargs") return e.set_varargs(*id, on);
      if (flag == "inline") return e.set_inline(*id, on);
      if (flag == "noreturn") return e.set_noreturn(*id, on);
      return e.set_custom_storage(*id, on);  // custom
    }
    if (kind == "function_convention") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      return e.set_calling_convention(*id, f.s("name"));
    }
    if (kind == "function_purge") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      return e.set_stack_purge(*id, f.n("purge"));
    }
    if (kind == "function_call_fixup") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      return e.set_call_fixup(*id, item.has("name") ? std::optional(f.s("name")) : std::nullopt);
    }
    if (kind == "tag_create") return e.create_function_tag(f.s("tag"), item.has("comment") ? f.s("comment") : std::string());
    if (kind == "tag_comment") return e.set_function_tag_comment(f.s("tag"), f.s("comment"));
    if (kind == "tag_rename") return e.rename_function_tag(f.s("tag"), f.s("new_name"), item.has("merge") && f.b("merge"));
    if (kind == "tag_delete") {
      auto gone = e.delete_function_tag(f.s("tag"));
      if (!gone) return std::unexpected(gone.error());
      return {};
    }
    if (kind == "function_tag") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      return f.b("on") ? e.add_function_tag(*id, f.s("tag")) : e.remove_function_tag(*id, f.s("tag"));
    }
    if (kind == "param_add" || kind == "local_add") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      auto v = new_variable(item.fields);
      if (!v) return std::unexpected(v.error());
      // The variable's own source, else the item's.
      const int own = v->source >= 0 ? v->source : source;
      auto made = kind == "param_add" ? e.add_parameter(*id, *v, own) : e.add_local(*id, *v, own);
      if (!made) return std::unexpected(made.error());
      return {};
    }
    if (kind == "union_facet") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      auto type = parse_type("type");
      if (!type) return std::unexpected(type.error());
      auto at = address("address");
      if (!at) return std::unexpected(at.error());
      return e.write_union_facet(*id, *type, f.n("field"), *at, static_cast<std::uint64_t>(f.i("hash")), f.b("address_based", true), source);
    }
    if (kind == "param_remove") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      return e.remove_parameter(*id, f.n("ordinal"));
    }
    if (kind == "param_move") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      return e.move_parameter(*id, f.n("from"), f.n("to"));
    }
    if (kind == "stack_variable") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      auto type = parse_type("type");
      if (!type) return std::unexpected(type.error());
      auto made = e.create_stack_variable(*id, f.s("name"), f.n("offset"), *type, source);
      if (!made) return std::unexpected(made.error());
      return {};
    }
    if (kind == "stack_clear") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      return e.clear_stack_variable(*id, f.n("offset"));
    }
    if (kind == "variable_rename") {
      auto id = variable();
      if (!id) return std::unexpected(id.error());
      return e.rename_symbol(*id, f.s("new_name"), source);
    }
    if (kind == "variable_retype") {
      auto id = variable();
      if (!id) return std::unexpected(id.error());
      auto type = parse_type("type");
      if (!type) return std::unexpected(type.error());
      return e.retype_variable(*id, *type, f.b("force"), source);
    }
    if (kind == "variable_comment") {
      auto id = variable();
      if (!id) return std::unexpected(id.error());
      return e.set_variable_comment(*id, f.s("comment"));
    }
    if (kind == "variable_remove") {
      auto id = variable();
      if (!id) return std::unexpected(id.error());
      return e.remove_variable(*id);
    }
    if (kind == "function_update") {
      auto id = function();
      if (!id) return std::unexpected(id.error());
      std::vector<edit::NewVariable> params;
      if (const Value* list = item.get("params"); list != nullptr && list->as_list() != nullptr) {
        for (const Value& v : *list->as_list()) {
          auto made = new_variable(v.as_object() != nullptr ? *v.as_object() : Value::Object{});
          if (!made) return std::unexpected(made.error());
          params.push_back(std::move(*made));
        }
      }
      std::optional<edit::NewVariable> result;
      if (item.has("return")) {
        auto type = parse_type("return");
        if (!type) return std::unexpected(type.error());
        result.emplace();
        result->type = *type;
      }
      std::optional<std::string> convention;
      if (item.has("convention")) convention = f.s("convention");
      const std::string mode = item.has("mode") ? f.s("mode") : "dynamic_all";
      const edit::FunctionUpdate how = mode == "custom" ? edit::FunctionUpdate::CustomStorage
                                       : mode == "dynamic_formal" ? edit::FunctionUpdate::DynamicFormalParams
                                                                  : edit::FunctionUpdate::DynamicAllParams;
      return e.update_function(*id, convention, result, std::move(params), how, item.has("force") && f.b("force"), source);
    }
    return fail(Errc::InvalidArgument, "no op called " + kind);
  });
}

}  // namespace

Result<void> check_expectations(const Target& target, const Item& item) {
  if (item.expect.empty()) return {};
  if (target.model == nullptr) return fail(Errc::InvalidArgument, "expectations need the program's listing model");
  const listing::ListingModel& m = *target.model;
  const Value* where = subject(item);
  if (where == nullptr || where->as_text() == nullptr) return fail(Errc::InvalidArgument, "nothing to expect things of: the op has no address");
  auto at = parse_address(target.program, *where->as_text());
  if (!at) return std::unexpected(at.error());
  const auto stale = [&](std::string_view key, std::string_view wanted, std::string_view found) {
    return fail(Errc::InvalidArgument, "stale: expected " + std::string(key) + " " + std::string(wanted) + " at " + at->str() + ", found " + std::string(found));
  };
  const auto shown = [](const std::optional<std::string>& s) { return s ? "\"" + *s + "\"" : std::string("none"); };
  const auto wanted_text = [](const Value& v) { return v.as_text() != nullptr ? std::optional(*v.as_text()) : std::nullopt; };
  for (const auto& [key, v] : item.expect) {
    if (key == "symbol") {
      const program::Symbol* s = m.primary_symbol(*at);
      const std::optional<std::string> found = s != nullptr ? std::optional(m.symbols().name(*s)) : std::nullopt;
      if (found != wanted_text(v)) return stale(key, shown(wanted_text(v)), shown(found));
    } else if (key == "function") {
      const bool found = m.function_at(*at) != nullptr;
      if (found != *v.as_bool()) return stale(key, *v.as_bool() ? "one" : "none", found ? "one" : "none");
    } else if (key == "code_unit") {
      const auto unit = m.defined_unit(*at);
      const std::string found = !unit ? "undefined" : unit->instruction ? "instruction" : "data";
      if (found != *v.as_text()) return stale(key, *v.as_text(), found);
    } else if (key == "data_type") {
      const std::optional<std::string> found = m.data_type_at(*at);
      if (found != wanted_text(v)) return stale(key, shown(wanted_text(v)), shown(found));
    } else if (key == "comment") {
      const std::string kind = item.text_or("kind", "EOL");
      const std::optional<std::string> found = m.comment_at(*at, static_cast<int>(comment_kind(kind)));
      if (found != wanted_text(v)) return stale(key, shown(wanted_text(v)), shown(found));
    } else if (key == "bytes") {
      const auto wanted = from_hex(*v.as_text()).value_or(Value::Bytes{});
      const std::vector<std::uint8_t> found = m.bytes(*at, static_cast<int>(wanted.size()));
      if (found != wanted) return stale(key, *v.as_text(), to_hex(found));
    } else if (key == "signature") {
      const program::Function* fn = m.function_at(*at);
      const std::optional<std::string> found = fn != nullptr ? std::optional(m.signature(*fn)) : std::nullopt;
      if (found != wanted_text(v)) return stale(key, shown(wanted_text(v)), shown(found));
    }
  }
  return {};
}

struct Applier::State {
  State(Target& target, ApplyOptions o) : options(std::move(o)), session(target, options, options.name.empty() ? "Apply ChangeSet" : options.name), target(target) {}
  ApplyOptions options;
  Session session;
  Target& target;
  std::size_t applied = 0;
};

Applier::Applier(Target& target, ApplyOptions options) : state_(std::make_unique<State>(target, std::move(options))) {}
Applier::~Applier() = default;

Result<Value> Applier::apply(const Item& item) {
  State& st = *state_;
  st.session.result = Value{};
  st.session.item_changes = {};
  Result<void> done = validate(item, &st.target.program, st.options.history);
  if (done) done = check_expectations(st.target, item);
  if (done) done = apply_item(st.session, st.target, item);
  if (!done) return fail(done.error().code, item.op + ": " + done.error().message);
  ++st.applied;
  return std::move(st.session.result);
}

db::Changes Applier::take_changes() { return std::exchange(state_->session.item_changes, {}); }

std::size_t Applier::applied() const { return state_->applied; }
bool Applier::rebased() const { return state_->session.rebased(); }

Result<Applied> apply(Target& target, const ChangeSet& changes, const ApplyOptions& options) {
  const std::string name = !options.name.empty() ? options.name : !changes.label.empty() ? changes.label : std::string("Apply ChangeSet");
  Session session(target, options, name);
  Applied out;
  const bool one = options.steps == ApplyOptions::Steps::One;
  // All or nothing: what's been done is undone, and the error is the failed item's.
  const auto roll_back = [&](std::size_t index, const Error& error) -> std::unexpected<Error> {
    if (one && session.committed()) {
      if (auto r = session.history(true); !r) return fail(r.error().code, "undoing after " + item_label(changes.items[index], index) + " failed: " + r.error().message);
      if (session.rebased()) (void)session.reopen();
    }
    return fail(error.code, item_label(changes.items[index], index) + ": " + error.message);
  };
  for (std::size_t i = 0; i < changes.items.size(); ++i) {
    const Item& item = changes.items[i];
    if (i > 0 && options.spacing.count() > 0) std::this_thread::sleep_for(options.spacing);
    Result<void> done = validate(item, &target.program, options.history);
    if (done) done = check_expectations(target, item);
    if (done) done = apply_item(session, target, item);
    if (!done) {
      if (!one && options.keep_going) {
        out.failures.push_back({i, item.n, done.error()});
        continue;
      }
      return roll_back(i, done.error());
    }
    ++out.applied;
    if (options.after_item) options.after_item(item, i);
  }
  out.rebased = session.rebased();
  return out;
}

Result<Applied> apply_to_archive(edit::Editor& editor, const ChangeSet& changes, const ApplyOptions& options) {
  const std::string name = !options.name.empty() ? options.name : !changes.label.empty() ? changes.label : std::string("Apply ChangeSet");
  for (std::size_t i = 0; i < changes.items.size(); ++i) {
    const Item& item = changes.items[i];
    Result<void> ok = about_types(item.op) ? validate(item, nullptr, false) : fail(Errc::InvalidArgument, "an archive takes only ops that are about types");
    if (ok && !item.expect.empty()) ok = fail(Errc::InvalidArgument, "an expectation needs a program");
    if (!ok) return fail(ok.error().code, item_label(item, i) + ": " + ok.error().message);
  }
  ArchiveCache archives;
  archives.host = options.type_sources;
  archives.programs = options.program_sources;
  archives.language_info = options.language_info;
  Applied out;
  std::optional<std::int64_t> made;
  if (options.steps == ApplyOptions::Steps::One) {
    // A step an item, each joined to the first, so each sees what the ones before it made (as a
    // program's apply does); a failure undoes the lot.
    const std::uint64_t before = editor.commits();
    for (std::size_t i = 0; i < changes.items.size(); ++i) {
      const Item& item = changes.items[i];
      const bool joined = editor.commits() != before;
      if (auto r = editor.step(name, [&]() { return type_op(editor, item, made, archives); }, joined); !r) {
        if (editor.commits() != before) {
          if (auto undone = editor.undo(); !undone) return fail(undone.error().code, "undoing after " + item_label(item, i) + " failed: " + undone.error().message);
        }
        return fail(r.error().code, item_label(item, i) + ": " + r.error().message);
      }
      ++out.applied;
      if (options.after_item) options.after_item(item, i);
    }
    return out;
  }
  for (std::size_t i = 0; i < changes.items.size(); ++i) {
    const Item& item = changes.items[i];
    if (i > 0 && options.spacing.count() > 0) std::this_thread::sleep_for(options.spacing);
    auto r = editor.step(item.op, [&]() { return type_op(editor, item, made, archives); });
    if (!r) {
      if (options.keep_going) {
        out.failures.push_back({i, item.n, r.error()});
        continue;
      }
      return fail(r.error().code, item_label(item, i) + ": " + r.error().message);
    }
    ++out.applied;
    if (options.after_item) options.after_item(item, i);
  }
  return out;
}

bool is_type_op(std::string_view op) { return about_types(op); }

}  // namespace geryon::changeset
