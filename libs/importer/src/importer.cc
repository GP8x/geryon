#include "geryon/importer/importer.hh"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <iterator>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <utility>

#include "geryon/base/hash.hh"
#include "geryon/base/process.hh"
#include "geryon/base/strings.hh"
#include "geryon/changeset/apply.hh"
#include "geryon/db/database.hh"
#include "geryon/edit/create.hh"
#include "geryon/edit/editor.hh"
#include "geryon/importer/importer_settings.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/loaders/container.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/source_languages.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "geryon/base/java_char.hh"
#include "geryon/project/naming.hh"
#include "geryon/project/project_state.hh"
#include "ordinals.hh"

namespace geryon::importer {

namespace {

/// Library.UNKNOWN.
constexpr std::string_view kUnknownLibrary = "<EXTERNAL>";

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

std::string parent_folder(const std::string& path) {
  const std::size_t slash = path.rfind('/');
  return slash == 0 || slash == std::string::npos ? "/" : path.substr(0, slash);
}

using loaders::Option;

constexpr std::string_view kProgramInfo = "Program Information";

std::int64_t now_millis() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

/// The loader the import asks for: by Ghidra's name, or the class analyzeHeadless's -loader takes.
const loaders::Loader* named_loader(std::string_view wanted, const compat::Profile& profile) {
  if (const loaders::Loader* l = loaders::find_loader(wanted)) return l;
  for (const compat::NameEntry& e : profile.loaders) {
    if (e.value == wanted) return loaders::find_loader(e.name);
  }
  return nullptr;
}

/// An item's outcome as a loader sees it: what failed says only what Java's exception would,
/// without the Applier's "<op>: " before it, as loaders log those messages as Ghidra's do.
Result<changeset::Value> as_loader_sees(Result<changeset::Value> made, const changeset::Item& item) {
  if (!made && made.error().message.starts_with(item.op + ": ")) made.error().message.erase(0, item.op.size() + 2);
  return made;
}

/// What the import does to the new program around the loader's ChangeSet.
class Building {
 public:
  Building(edit::Editor& editor, const program::Program& program) : editor_(editor), program_(program) {}

  Result<void> set_option(std::string_view name, std::string_view type, const std::string& value) {
    const auto stored = compat::Profile::lookup(program_.profile().option_types, type);
    if (!stored) return fail(Errc::Unsupported, "no option type " + std::string(type));
    return editor_.set_option(kProgramInfo, name, *stored, value);
  }

  /// AbstractProgramLoader.setProgramProperties.
  Result<void> program_properties(const loaders::ByteProvider& provider, std::string_view format) {
    const std::string md5 = md5_hex(provider.bytes());
    const std::string sha256 = sha256_hex(provider.bytes());
    return editor_.step("Set program properties", [&]() -> Result<void> {
      if (!provider.location().empty()) {
        if (auto r = set_option("Executable Location", "STRING_TYPE", provider.location()); !r) return r;
      }
      if (!format.empty()) {
        if (auto r = set_option("Executable Format", "STRING_TYPE", std::string(format)); !r) return r;
      }
      // Ghidra's FSRL with each level's MD5: a container's file names its container's too.
      if (const std::string fsrl = provider.qualified_fsrl(); !fsrl.empty()) {
        if (auto r = set_option("FSRL", "STRING_TYPE", fsrl); !r) return r;
      }
      if (auto r = set_option("Executable MD5", "STRING_TYPE", md5); !r) return r;
      return set_option("Executable SHA256", "STRING_TYPE", sha256);
    });
  }

  /// AbstractProgramLoader.applyProcessorLabels: memory-mapped registers always, and the processor's
  /// own symbols where its blocks are or the option says.
  Result<void> processor_labels(const std::vector<Option>& options) {
    const bool apply_all = loaders::option_bool(options, loaders::kApplyLabelsOption, true);
    const bool anchor = loaders::option_bool(options, loaders::kAnchorLabelsOption, true);
    auto pspec = lang::read_processor_spec(program_.language().processor_spec);
    if (!pspec) return std::unexpected(pspec.error());
    std::vector<std::pair<program::Address, program::Address>> defined;
    for (const lang::ProcessorSpecInfo::MemoryBlockSpec& spec : pspec->default_memory_blocks) {
      for (const program::MemoryBlock& b : program_.blocks()) {
        if (b.name == spec.name) defined.emplace_back(b.start, b.end());
      }
    }
    const auto in_defined = [&](program::Address a) {
      return std::ranges::any_of(defined, [&](const auto& r) { return r.first.space == a.space && r.first.offset <= a.offset && a.offset <= r.second.offset; });
    };
    return editor_.step("Finalize load", [&]() -> Result<void> {
      for (const program::Register& reg : program_.registers().all()) {
        if (reg.space == nullptr || !reg.space->is_memory()) continue;
        if (auto r = label(reg.name, {reg.space, reg.offset}, std::nullopt, false, true, true); !r) return r;
      }
      program::Address next;
      for (const lang::ProcessorSpecInfo::VolatileSymbol& s : pspec->default_symbols) {
        program::Address at = next;
        if (s.address != "next") at = program_.addresses().parse(s.address).value_or(program::Address{});
        if (!at.valid()) continue;
        next = program::Address{at.space, at.offset + static_cast<std::uint64_t>(std::max(s.size, 0))};
        const bool required = in_defined(at);
        if (!required && !apply_all) continue;
        if (auto r = label(s.name, at, s.description, s.entry, false, !required && anchor); !r) return r;
      }
      // GhidraProgramUtilities.resetAnalysisFlags: what the loader marked (the XML Input Format's
      // markProgramAnalyzed) is taken away, so the program is still to be analyzed.
      if (auto r = editor_.remove_option(kProgramInfo, "Analyzed"); !r) return r;
      return editor_.remove_option(kProgramInfo, "Should Ask To Analyze");
    });
  }

  /// AbstractProgramLoader.setSourceLanguages: the languages SourceLanguageService.find finds, as
  /// the Rust, Swift and Objective-C modules' SourceLanguages look for them, sorted and joined
  /// (ProgramDB.setSourceLanguageIDs). What they apply when analyzed is Source Language Support's.
  ///
  Result<void> source_languages() {
    const std::set<std::string> found = program::find_source_languages(program_);
    std::string joined;
    for (const std::string& id : found) joined += (joined.empty() ? "" : ", ") + id;
    return editor_.step("Set Source Languages", [&]() { return set_option("Source Languages", "STRING_TYPE", joined); });
  }

 private:
  /// AbstractProgramLoader.createSymbol. A name SymbolUtilities refuses leaves nothing.
  Result<void> label(const std::string& name, program::Address at, const std::optional<std::string>& comment, bool entry, bool primary, bool pin) {
    auto id = editor_.create_label(at, name, 0, editor_.imported_source());
    if (!id) return id.error().code == Errc::InvalidArgument ? Result<void>{} : Result<void>(std::unexpected(id.error()));
    if (comment) {
      if (auto r = editor_.set_comment(at, edit::CommentKind::Eol, *comment); !r) return r;
    }
    if (entry) {
      if (auto r = editor_.add_entry_point(at); !r) return r;
    }
    if (primary) {
      if (auto r = editor_.set_primary(*id); !r) return std::unexpected(r.error());
    }
    if (pin) {
      if (auto r = editor_.set_pinned(*id, true); !r) return r;
    }
    return {};
  }

  edit::Editor& editor_;
  const program::Program& program_;
};

/// What a loader asks of the program it writes to, as the program and its model have it now.
class ProgramView : public loaders::ProgramSink {
 public:
  std::vector<loaders::BlockInfo> blocks() const override {
    std::vector<loaders::BlockInfo> out;
    for (const program::MemoryBlock& b : view_program().blocks()) {
      out.push_back({b.name, {b.start.space->name, b.start.offset}, b.length, b.flags, b.initialized(), b.start.space->is_overlay(), b.comment});
    }
    return out;
  }
  std::vector<std::string> spaces() const override {
    std::vector<std::string> out;
    for (const auto& space : view_program().addresses().spaces()) out.push_back(space->name);
    return out;
  }

  std::vector<SymbolInfo> symbols_at(const loaders::AddressValue& at) const override {
    std::vector<SymbolInfo> out;
    const auto a = address(at);
    if (!a) return out;
    for (const listing::ListingModel::StoredSymbol& s : view_model().symbols_at(*a)) out.push_back(symbol_info(s.id, s.primary, s.function));
    return out;
  }
  std::vector<loaders::AddressValue> entry_points() const override {
    std::vector<loaders::AddressValue> out;
    for (const program::Address& at : view_model().entry_points()) out.push_back({at.space->name, at.offset});
    return out;
  }
  std::vector<NamedSymbol> global_symbols_named(const std::string& name) const override {
    std::vector<NamedSymbol> out;
    const program::SymbolTable& table = view_model().symbols();
    for (const program::Symbol& s : table.all()) {
      if (s.type != table.label_type && s.type != table.function_type) continue;
      if (table.parent_namespace(s) != 0 || table.name(s) != name || table.external(s)) continue;
      out.push_back({{s.address.space->name, s.address.offset}, symbol_info(s.id, table.primary(s), s.type == table.function_type), s.pinned});
    }
    return out;
  }
  std::vector<loaders::AddressValue> symbol_addresses(const loaders::AddressValue& first, const loaders::AddressValue& last) const override {
    std::vector<loaders::AddressValue> out;
    const auto a = address(first);
    const auto b = address(last);
    if (!a || !b) return out;
    for (const program::Address& at : view_model().symbol_addresses(*a, *b)) out.push_back({at.space->name, at.offset});
    return out;
  }
  std::optional<SymbolInfo> primary_symbol(const loaders::AddressValue& at) const override {
    const auto a = address(at);
    if (!a) return std::nullopt;
    const program::Symbol* s = view_model().primary_symbol(*a);
    if (s == nullptr) return std::nullopt;
    return symbol_info(s->id, true, s->type == view_model().symbols().function_type);
  }
  std::optional<bool> function_at(const loaders::AddressValue& at) const override {
    const auto a = address(at);
    if (!a) return std::nullopt;
    const program::Function* f = view_model().function_at(*a);
    if (f == nullptr || f->entry != *a) return std::nullopt;
    return f->thunked.has_value();
  }
  std::optional<UnitInfo> unit_containing(const loaders::AddressValue& at) const override {
    const auto a = address(at);
    if (!a) return std::nullopt;
    const auto unit = view_model().defined_unit(*a);
    if (!unit) return std::nullopt;
    UnitInfo u{{unit->first.space->name, unit->first.offset}, unit->last.offset - unit->first.offset + 1, unit->instruction, std::nullopt, std::nullopt};
    if (!unit->instruction) {
      u.data_type = view_model().data_type_at(unit->first);
      u.data_path = view_model().data_type_path_at(unit->first);
    }
    return u;
  }
  std::optional<std::string> flow_type(const loaders::AddressValue& at) const override {
    const auto a = address(at);
    if (!a) return std::nullopt;
    const auto unit = view_model().defined_unit(*a);
    if (!unit || !unit->instruction || unit->first != *a) return std::nullopt;
    return view_model().flow_type_at(*a);
  }
  std::vector<ScalarInfo> scalars(const loaders::AddressValue& at) const override {
    std::vector<ScalarInfo> out;
    const auto a = address(at);
    if (!a) return out;
    for (const auto& s : view_model().scalar_operands(*a)) out.push_back({s.op, s.value, s.bits, s.is_signed});
    return out;
  }
  std::vector<UnitInfo> units_in(const loaders::AddressValue& first, const loaders::AddressValue& last) const override {
    std::vector<UnitInfo> out;
    const auto a = address(first), b = address(last);
    if (!a || !b) return out;
    for (const auto& unit : view_model().defined_units(*a, *b)) {
      if (unit.first.offset < a->offset) continue;
      UnitInfo u{{unit.first.space->name, unit.first.offset}, unit.last.offset - unit.first.offset + 1, unit.instruction, std::nullopt, std::nullopt};
      if (!unit.instruction) u.data_path = view_model().data_type_path_at(unit.first);
      out.push_back(std::move(u));
    }
    return out;
  }
  std::optional<loaders::AddressValue> comment_unit(const loaders::AddressValue& at) const override {
    const auto a = address(at);
    if (!a || view_program().block_at(*a) == nullptr) return std::nullopt;
    const auto unit = view_model().defined_unit(*a);
    if (!unit || unit->first == *a) return at;
    if (unit->instruction) return loaders::AddressValue{unit->first.space->name, unit->first.offset};
    const auto inner = view_model().primitive_at(*a).value_or(unit->first);
    return loaders::AddressValue{inner.space->name, inner.offset};
  }
  std::optional<std::string> comment(const loaders::AddressValue& at, const std::string& kind) const override {
    const auto a = address(at);
    if (!a) return std::nullopt;
    // The Comments table's columns, as CommentType orders them.
    static constexpr std::array<std::string_view, 5> kKinds = {"EOL", "PRE", "POST", "PLATE", "REPEATABLE"};
    const auto it = std::ranges::find(kKinds, kind);
    if (it == kKinds.end()) return std::nullopt;
    const auto unit = comment_unit(at);
    const auto kept = unit ? address(*unit) : std::nullopt;
    std::optional<std::string> stored = view_model().comment_at(kept.value_or(*a), static_cast<int>(it - kKinds.begin()));
    if (stored || kind != "EOL") return stored;
    return view_model().component_comment_at(*a);
  }
  std::vector<ReferenceInfo> references_from(const loaders::AddressValue& from) const override {
    std::vector<ReferenceInfo> out;
    const auto a = address(from);
    if (!a) return out;
    for (const listing::ListingModel::Xref& x : view_model().references_from(*a)) {
      if (x.from == *a) out.push_back({{x.to.space->name, x.to.offset}, x.type, x.op});
    }
    return out;
  }
  std::optional<std::vector<std::byte>> read(const loaders::AddressValue& at, std::size_t n) const override {
    const auto a = address(at);
    if (!a) return std::nullopt;
    std::vector<std::byte> out(n);
    for (std::size_t done = 0; done < n;) {
      const program::Address here{a->space, a->offset + done};
      const program::MemoryBlock* b = view_program().block_at(here);
      if (b == nullptr || !b->initialized()) return std::nullopt;
      const std::size_t run = static_cast<std::size_t>(std::min<std::uint64_t>(n - done, b->end().offset - here.offset + 1));
      if (!view_program().read_block(*b, here.offset - b->start.offset, std::span(out).subspan(done, run))) return std::nullopt;
      done += run;
    }
    return out;
  }
  std::optional<std::vector<std::byte>> read_original(const loaders::AddressValue& at, std::size_t n) const override {
    const auto a = address(at);
    if (!a) return std::nullopt;
    std::vector<std::byte> out(n);
    for (std::size_t i = 0; i < n; ++i) {
      const program::Address here{a->space, a->offset + i};
      if (view_program().block_at(here) == nullptr) return std::nullopt;
      out[i] = static_cast<std::byte>(view_program().original_byte(here));
    }
    return out;
  }
  std::optional<NamespaceInfo> function_containing(const loaders::AddressValue& at) const override {
    const auto a = address(at);
    if (!a) return std::nullopt;
    const program::Function* f = view_model().function_containing(*a);
    if (f == nullptr || f->symbol == nullptr) return std::nullopt;
    return NamespaceInfo{f->symbol->id, view_model().symbols().name(*f->symbol)};
  }
  std::optional<std::int64_t> namespace_named(std::int64_t parent, const std::string& name) const override {
    const program::SymbolTable& table = view_model().symbols();
    for (const program::Symbol& s : table.all()) {
      const bool is_namespace = s.type == table.namespace_type || s.type == table.class_type || s.type == table.library_type;
      if (is_namespace && s.parent == parent && table.name(s) == name) return s.id;
    }
    return std::nullopt;
  }
  std::optional<TypeInfo> data_type(const std::string& category, const std::string& name) const override {
    const program::DataTypeManager& types = view_model().types();
    const std::string path = (category == "/" ? "/" : category + "/") + name;
    if (category == "/" && name == "undefined") {
      TypeInfo out;
      out.kind = TypeInfo::Kind::Default;
      out.path = out.name = out.display_name = "undefined";
      out.path_name = "/undefined";
      out.length = out.aligned_length = 1;
      return out;
    }
    const program::DataTypeRecord* t = types.listed_named(path);
    if (t != nullptr && types.path(t->id) != path) t = nullptr;
    if (t != nullptr) {
      TypeInfo out;
      using K = program::TypeKind;
      switch (t->kind) {
        case K::Builtin: out.kind = TypeInfo::Kind::Builtin; break;
        case K::Composite: out.kind = t->is_union ? TypeInfo::Kind::Union : TypeInfo::Kind::Structure; break;
        case K::Array: out.kind = TypeInfo::Kind::Array; break;
        case K::Pointer: out.kind = TypeInfo::Kind::Pointer; break;
        case K::Typedef: out.kind = TypeInfo::Kind::Typedef; break;
        case K::FunctionDef: out.kind = TypeInfo::Kind::Function; break;
        case K::Enum: out.kind = TypeInfo::Kind::Enum; break;
        default: out.kind = TypeInfo::Kind::Builtin; break;
      }
      out.path = path;
      out.name = types.name(t->id);
      out.display_name = types.display_name(t->id);
      out.path_name = types.path(t->id);
      out.length = out.program_length = types.length(t->id);
      out.aligned_length = out.program_aligned_length = types.aligned_length(t->id);
      out.zero_length = types.zero_length(t->id);
      if (t->builtin != nullptr) {
        out.java_class = std::string(t->builtin->class_name);
        out.dynamic = out.length < 0;
      }
      return out;
    }
    if (category != "/") return std::nullopt;
    // DataOrganizationImpl.getDefaultOrganization(): the built-in manager's.
    const std::optional<std::size_t> standard = view_program().profile().default_organization();
    for (const compat::BuiltinType& b : view_program().profile().builtins) {
      if (b.name != name) continue;
      const auto m = types.builtin_metrics(b.class_name);
      TypeInfo out;
      out.kind = b.kind == "pointer" ? TypeInfo::Kind::Pointer : b.kind == "typedef" ? TypeInfo::Kind::Typedef : TypeInfo::Kind::Builtin;
      out.path = out.name = out.display_name = std::string(b.name);
      out.path_name = "/" + std::string(b.name);
      out.length = out.program_length = m.length;
      out.aligned_length = out.program_aligned_length = m.aligned_length;
      if (standard && *standard < b.length.size() && *standard < b.aligned_length.size()) {
        out.length = b.length[*standard];
        out.aligned_length = b.aligned_length[*standard];
      }
      out.zero_length = b.zero_length;
      out.dynamic = m.length < 0;
      out.java_class = std::string(b.class_name);
      return out;
    }
    return std::nullopt;
  }
  int pointer_size() const override { return view_program().pointer_size(); }
  bool is_parameter_offset(std::int64_t offset) const override {
    const program::PrototypeModel* model = view_model().functions().conventions().default_model();
    if (model == nullptr) return false;
    const std::int64_t base = model->stack_parameter_offset().value_or(model->stackshift());
    return view_program().stack_grows_negative() ? offset >= base : offset < base;
  }
  std::optional<LibraryInfo> library_named(const std::string& name) const override {
    const program::SymbolTable& table = view_model().symbols();
    for (const program::Symbol& s : table.all()) {
      if (s.type == table.library_type && table.name(s) == name) return LibraryInfo{s.id, s.library_path};
    }
    return std::nullopt;
  }
  std::optional<std::int64_t> equate_value(const std::string& name) const override {
    const auto equates = view_program().equates();
    if (!equates) return std::nullopt;
    for (const program::Equate& e : *equates) {
      if (e.name == name) return e.value;
    }
    return std::nullopt;
  }
  bool has_bookmark(const loaders::AddressValue& at, const std::string& type, const std::string& category) const override {
    const auto a = address(at);
    const auto marks = view_program().bookmarks();
    if (!a || !marks) return false;
    return std::ranges::any_of(*marks, [&](const program::Bookmark& b) { return b.address == *a && b.type == type && b.category == category; });
  }
  bool has_option(const std::string& list, const std::string& name) const override { return view_program().option(list, name).has_value(); }
  bool has_property(const std::string& map, const loaders::AddressValue& at) const override {
    const auto a = address(at);
    const auto values = view_program().property_values();
    if (!a || !values) return false;
    return std::ranges::any_of(*values, [&](const program::PropertyValue& v) { return v.map == map && v.address == *a; });
  }
  std::vector<GroupInfo> root_groups() const override {
    std::vector<GroupInfo> out;
    auto trees = view_program().program_trees();
    if (!trees || trees->empty()) return out;
    // TreeManager.getDefaultRootModule: the first tree's record.
    program::ProgramTree& tree = *std::ranges::min_element(*trees, {}, &program::ProgramTree::id);
    for (const std::int64_t child : tree.children[0]) {
      GroupInfo g;
      g.fragment = child < 0;
      g.name = g.fragment ? tree.fragments[-child] : tree.modules[child];
      if (g.fragment && !tree.ranges[-child].empty()) {
        const auto& ranges = tree.ranges[-child];
        g.min = loaders::AddressValue{ranges.front().first.space->name, ranges.front().first.offset};
        g.max = loaders::AddressValue{ranges.back().second.space->name, ranges.back().second.offset};
      }
      out.push_back(std::move(g));
    }
    return out;
  }

  /// ExternalManager.getLibraries: UNKNOWN first, then as they were made.
  [[nodiscard]] std::vector<const program::Symbol*> libraries() const {
    const listing::ListingModel& model = view_model();
    std::vector<const program::Symbol*> out;
    for (const program::Symbol& s : model.symbols().all()) {
      if (model.symbols().type_name(s) == "Library") out.push_back(&s);
    }
    std::ranges::stable_sort(out, [](const program::Symbol* a, const program::Symbol* b) {
      return std::pair{a->stored_name != kUnknownLibrary, a->id} < std::pair{b->stored_name != kUnknownLibrary, b->id};
    });
    return out;
  }
  /// Program.getName.
  [[nodiscard]] virtual std::string view_name() const = 0;
  [[nodiscard]] const listing::ListingModel& listing() const { return view_model(); }
  /// A Program Information option.
  [[nodiscard]] std::optional<std::string> view_info(std::string_view name) const { return view_program().option(kProgramInfo, name); }

 protected:
  [[nodiscard]] virtual const program::Program& view_program() const = 0;
  [[nodiscard]] virtual const listing::ListingModel& view_model() const = 0;

  std::optional<program::Address> address(const loaders::AddressValue& v) const {
    const program::AddressSpace* space = view_program().addresses().find(v.space);
    if (space == nullptr) return std::nullopt;
    return program::Address{space, v.offset};
  }
  SymbolInfo symbol_info(std::int64_t id, bool primary, bool function) const {
    SymbolInfo out;
    out.id = id;
    out.primary = primary;
    out.function = function;
    if (const program::Symbol* s = view_model().symbols().find(id)) {
      out.name = view_model().symbols().name(*s);
      out.source = view_model().symbols().source_name(s->source);
      out.parent = view_model().symbols().parent_namespace(*s);
    }
    return out;
  }

};

/// A program a load is building: what it's made of, and the sink its loader writes to.
class NewProgram final : public ProgramView {
 public:
  NewProgram(std::string path, loaders::ProgramIdentity identity, std::string name)
      : path_(std::move(path)), identity_(std::move(identity)), name_(std::move(name)) {}

  Result<void> open(const project::FileEntry& file, std::unique_ptr<program::Program> program,
                    const db::StoreOptions& store, std::string_view loader, loaders::MessageLog& log, const loaders::ByteProvider& provider) {
    program_ = std::move(program);
    auto editor = edit::Editor::open(*program_, file.item.data_dir, store);
    if (!editor) return std::unexpected(editor.error());
    editor_ = std::move(*editor);
    editor_->set_writer(nullptr, std::string(loader));
    if (auto r = reopen(); !r) return std::unexpected(r.error());
    Building building(*editor_, *program_);
    if (auto r = building.program_properties(provider, identity_.format.empty() ? loader : std::string_view(identity_.format)); !r) return r;
    // AbstractProgramLoader.createProgram: the image base, in the default space.
    if (identity_.image_base && *identity_.image_base != program_->image_base().offset) {
      const program::Address base{program_->addresses().default_space(), *identity_.image_base};
      if (auto r = editor_->step("Set image base", [&]() { return editor_->set_image_base(base, *model_); }); !r) return r;
      if (auto r = reopen(); !r) return std::unexpected(r.error());
    }
    target_ = std::make_unique<changeset::Target>(changeset::Target{*editor_, *program_, model_.get(), {}, {}, {}, {}, {}});
    target_->reopen_model = [this]() { return reopen(); };
    target_->attachment = [this](std::string_view name) -> std::optional<std::span<const std::byte>> {
      const auto found = attachments_.find(std::string(name));
      if (found == attachments_.end()) return std::nullopt;
      return found->second.bytes;
    };
    target_->log = [&log](std::string message) { log.append(std::move(message)); };
    changeset::ApplyOptions options;
    options.name = "Loading - " + std::string(loader);
    applier_ = std::make_unique<changeset::Applier>(*target_, options);
    return {};
  }

  Result<changeset::Value> apply(changeset::Item item) override { return as_loader_sees(applier_->apply(item), item); }
  void attach(std::string name, loaders::Attachment bytes) override { attachments_[std::move(name)] = std::move(bytes); }

  /// What every Ghidra loader does after its own (AbstractProgramLoader.load), before the
  /// post-load fixups and the first save.
  Result<void> post_load(const std::vector<Option>& options) {
    Building building(*editor_, *program_);
    if (auto r = building.processor_labels(options); !r) return r;
    return building.source_languages();
  }
  /// The first save, into the project file Loaded.save made for it.
  Result<void> save(const std::filesystem::path& item_dir) {
    if (unsaveable_) return std::unexpected(*unsaveable_);
    editor_->set_item_dir(item_dir);
    return editor_->save({});
  }
  /// Where its save makes its file: the folder (as asked, its links not yet followed) and the
  /// name; a "Keep both" save's other name.
  void destination(std::string folder, std::string file_name) {
    folder_ = std::move(folder);
    file_name_ = std::move(file_name);
    path_ = project::join_path(folder_, file_name_);
  }
  [[nodiscard]] const std::string& folder() const { return folder_; }
  [[nodiscard]] const std::string& file_name() const { return file_name_; }
  /// Its libraries whose path is `from` given `to`: a program of its load saved under another
  /// name ("Keep both"), where Ghidra's links keep naming the file there.
  Result<void> relink(const std::string& from, const std::string& to) {
    std::vector<std::string> names;
    for (const program::Symbol& s : model_->symbols().all()) {
      if (model_->symbols().type_name(s) == "Library" && s.library_path == from) names.push_back(s.stored_name);
    }
    for (const std::string& n : names) {
      auto r = apply(changeset::Item{"external_library", {{"name", changeset::Value::text(n)}, {"path", changeset::Value::text(to)}}});
      if (!r) return std::unexpected(r.error());
    }
    return {};
  }
  /// A program whose folder or name the project can't hold: loaded in memory, its save failing
  /// with this.
  void unsaveable(Error why) { unsaveable_ = std::move(why); }
  [[nodiscard]] const std::optional<Error>& unsaveable() const { return unsaveable_; }

  [[nodiscard]] const listing::ListingModel& model() const { return *model_; }
  [[nodiscard]] listing::ListingModel& model() { return *model_; }
  [[nodiscard]] edit::Editor& editor() { return *editor_; }
  [[nodiscard]] const program::Program& program() const { return *program_; }
  /// Program.getName: its file's name, whatever the project's file is called.
  [[nodiscard]] std::string name() const { return name_; }
  [[nodiscard]] std::string view_name() const override { return name_; }
  /// A Program Information option.
  [[nodiscard]] std::optional<std::string> info(std::string_view name) const { return program_->option(kProgramInfo, name); }
  [[nodiscard]] std::string default_space_name() const { return program_->addresses().default_space()->name; }
  /// Whether a memory block holds an address and can execute.
  [[nodiscard]] bool executable(const program::Address& a) const {
    const program::MemoryBlock* b = program_->block_at(a);
    return b != nullptr && (b->flags & program::MemoryBlock::Execute) != 0;
  }

  [[nodiscard]] const std::string& path() const { return path_; }
  [[nodiscard]] const loaders::ProgramIdentity& identity() const { return identity_; }

 private:
  const program::Program& view_program() const override { return *program_; }
  const listing::ListingModel& view_model() const override { return *model_; }

  Result<listing::ListingModel*> reopen() {
    auto opened = listing::ListingModel::open(*program_, listing::ListingModel::default_config(*program_));
    if (!opened) return std::unexpected(opened.error());
    model_ = std::move(*opened);
    editor_->use_model(model_.get());
    if (target_) target_->model = model_.get();
    return model_.get();
  }

  std::string path_;
  std::string folder_, file_name_;
  loaders::ProgramIdentity identity_;
  std::string name_;
  std::unique_ptr<program::Program> program_;
  std::unique_ptr<edit::Editor> editor_;
  std::unique_ptr<listing::ListingModel> model_;
  std::unique_ptr<changeset::Target> target_;
  std::unique_ptr<changeset::Applier> applier_;
  std::map<std::string, loaders::Attachment> attachments_;
  std::optional<Error> unsaveable_;
};

/// A program open in a window, which Add to Program's loader writes to through its editor: its
/// items one step of undo.
class OpenProgram final : public ProgramView {
 public:
  OpenProgram(edit::Editor& editor, const program::Program& program, listing::ListingModel& model, std::string_view loader, loaders::MessageLog& log,
              db::Changes* changed)
      : editor_(editor), program_(program), model_(model), changed_(changed), target_{editor, program, &model, {}, {}, {}, {}, {}} {
    target_.attachment = [this](std::string_view name) -> std::optional<std::span<const std::byte>> {
      const auto found = attachments_.find(std::string(name));
      if (found == attachments_.end()) return std::nullopt;
      return found->second.bytes;
    };
    target_.log = [&log](std::string message) { log.append(std::move(message)); };
    changeset::ApplyOptions options;
    options.name = "Loading - " + std::string(loader);
    options.collect_changes = changed != nullptr;
    applier_ = std::make_unique<changeset::Applier>(target_, options);
  }

  Result<changeset::Value> apply(changeset::Item item) override {
    auto made = as_loader_sees(applier_->apply(item), item);
    if (made && changed_ != nullptr) {
      // Every step the item took, where it took more than one.
      changed_->merge(applier_->take_changes());
    }
    return made;
  }
  void attach(std::string name, loaders::Attachment bytes) override { attachments_[std::move(name)] = std::move(bytes); }
  [[nodiscard]] std::size_t applied() const { return applier_->applied(); }
  [[nodiscard]] std::string view_name() const override { return program_.name(); }

 private:
  const program::Program& view_program() const override { return program_; }
  const listing::ListingModel& view_model() const override { return model_; }

  edit::Editor& editor_;
  const program::Program& program_;
  listing::ListingModel& model_;
  db::Changes* changed_;
  changeset::Target target_;
  std::unique_ptr<changeset::Applier> applier_;
  std::map<std::string, loaders::Attachment> attachments_;
};

/// FSRL's escapes undone.
std::string fsrl_unescape(std::string_view text) {
  std::string out;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '%' && i + 2 < text.size() && std::isxdigit(static_cast<unsigned char>(text[i + 1])) != 0 && std::isxdigit(static_cast<unsigned char>(text[i + 2])) != 0) {
      out.push_back(static_cast<char>(std::stoi(std::string(text.substr(i + 1, 2)), nullptr, 16)));
      i += 2;
    } else {
      out.push_back(text[i]);
    }
  }
  return out;
}

/// FSUtilities.appendPath for two parts: one slash between them.
std::string append_path(std::string a, std::string_view b) {
  if (b.empty()) return a;
  if (a.empty()) return std::string(b);
  const bool ends = a.back() == '/' || a.back() == '\\';
  const bool starts = b.front() == '/' || b.front() == '\\';
  if (!ends && !starts) {
    a += '/';
  } else if (ends && starts) {
    b.remove_prefix(1);
  }
  return a + std::string(b);
}

/// FilenameUtils.getFullPath: up to and including the last separator.
std::string full_path_of(std::string_view path) {
  const std::size_t slash = path.find_last_of("/\\");
  return slash == std::string_view::npos ? std::string() : std::string(path.substr(0, slash + 1));
}

/// FilenameUtils.isRFC3986HostName: the parts between dots each a letter or digit and then
/// letters, digits and '-', only the last of them may be empty.
bool rfc3986_host_name(std::string_view host) {
  for (std::size_t start = 0;;) {
    const std::size_t dot = host.find('.', start);
    const std::string_view part = host.substr(start, dot == std::string_view::npos ? std::string_view::npos : dot - start);
    if (part.empty()) return dot == std::string_view::npos;
    const auto alnum = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) != 0; };
    if (!alnum(part.front()) || !std::ranges::all_of(part, [&](char c) { return alnum(c) || c == '-'; })) return false;
    if (dot == std::string_view::npos) return true;
    start = dot + 1;
  }
}

/// A UTF-8 string's UTF-16 code units, as Java's String holds it (a character past the BMP a
/// surrogate pair).
std::u16string utf16_of(std::string_view s) {
  std::u32string points;
  if (!project::decode_utf8(s, points)) return {};
  std::u16string out;
  for (const char32_t c : points) {
    if (c > 0xffff) {
      out.push_back(static_cast<char16_t>(0xd800 + ((c - 0x10000) >> 10)));
      out.push_back(static_cast<char16_t>(0xdc00 + ((c - 0x10000) & 0x3ff)));
    } else {
      out.push_back(static_cast<char16_t>(c));
    }
  }
  return out;
}

/// The first code point of a UTF-8 string and how many bytes it takes (U+FFFD for a byte that
/// starts none).
std::pair<char32_t, std::size_t> first_code_point(std::string_view s) {
  if (s.empty()) return {0, 0};
  const auto b = static_cast<unsigned char>(s[0]);
  const std::size_t n = b < 0x80 ? 1 : (b & 0xe0) == 0xc0 ? 2 : (b & 0xf0) == 0xe0 ? 3 : (b & 0xf8) == 0xf0 ? 4 : 0;
  if (n == 0 || n > s.size()) return {0xfffd, 1};
  std::u32string points;
  if (!project::decode_utf8(s.substr(0, n), points) || points.size() != 1) return {0xfffd, 1};
  return {points.front(), n};
}

/// String.split(regex) of a one-character regex: the empty strings at the end dropped.
std::vector<std::string_view> java_split(std::string_view s, char by) {
  std::vector<std::string_view> out;
  for (std::size_t start = 0;;) {
    const std::size_t at = s.find(by, start);
    out.push_back(s.substr(start, at == std::string_view::npos ? std::string_view::npos : at - start));
    if (at == std::string_view::npos) break;
    start = at + 1;
  }
  while (out.size() > 1 && out.back().empty()) out.pop_back();
  if (out.size() == 1 && out.front().empty() && !s.empty()) out.clear();  // all separators
  return out;
}

/// FilenameUtils.isIPv4Address: four groups of one to three digits, each at most 255, none with a
/// leading zero.
bool ipv4_address(std::string_view s) {
  const std::vector<std::string_view> groups = java_split(s, '.');
  if (groups.size() != 4 || s.ends_with('.')) return false;
  for (const std::string_view g : groups) {
    if (g.empty() || g.size() > 3 || !std::ranges::all_of(g, [](char c) { return c >= '0' && c <= '9'; })) return false;
    if (std::stoi(std::string(g)) > 255 || (g.size() > 1 && g.front() == '0')) return false;
  }
  return true;
}

/// FilenameUtils.isIPv6Address: at most one "::", no lone ':' at either end, at most eight groups
/// (an empty one counting, one empty in a row), each Integer.parseInt(…, 16) of up to four
/// characters within 0xffff, the last one an IPv4 address worth two; eight in all, or fewer with
/// a "::".
bool ipv6_address(std::string_view s) {
  const bool compressed = s.find("::") != std::string_view::npos;
  if (compressed && s.find("::") != s.rfind("::")) return false;
  if ((s.starts_with(':') && !s.starts_with("::")) || (s.ends_with(':') && !s.ends_with("::"))) return false;
  std::vector<std::string_view> octets = java_split(s, ':');
  if (compressed) {
    if (s.ends_with("::")) {
      octets.emplace_back();
    } else if (s.starts_with("::") && !octets.empty()) {
      octets.erase(octets.begin());
    }
  }
  if (octets.size() > 8) return false;
  int valid = 0, empty = 0;
  for (std::size_t i = 0; i < octets.size(); ++i) {
    const std::string_view octet = octets[i];
    if (octet.empty()) {
      if (++empty > 1) return false;
    } else {
      empty = 0;
      if (i == octets.size() - 1 && octet.find('.') != std::string_view::npos) {
        if (!ipv4_address(octet)) return false;
        valid += 2;
        continue;
      }
      // Integer.parseInt(octet, 16) over its UTF-16 chars: a sign, then what Character.digit takes.
      const std::u16string units = utf16_of(octet);
      if (units.empty() || units.size() > 4) return false;  // bytes no UTF-8 holds: Java's U+FFFD, no digit
      std::size_t at = 0;
      const bool negative = units.front() == u'-';
      if (units.front() == u'-' || units.front() == u'+') ++at;
      if (at == units.size()) return false;
      long value = 0;
      for (; at < units.size(); ++at) {
        const int digit = loaders::java_char_digit(units[at], 16);
        if (digit < 0) return false;
        value = value * 16 + digit;
      }
      if (negative) value = -value;
      if (value < 0 || value > 0xffff) return false;
    }
    ++valid;
  }
  return valid <= 8 && (valid >= 8 || compressed);
}

/// FilenameUtils.getPrefixLength (commons-io 2.19, where FileSystem.getCurrent() has no drive
/// letters): -1 for a name that isn't valid (one starting with ':', a non-letter's "x:", "//"
/// with no host after it), else how long its prefix is: a root ("/"), a drive ("C:", "C:/"), a
/// home ("~", "~user/", longer than the name when no separator follows), a UNC host ("//host/").
/// A host is isValidHostName's: an IPv6 address or an RFC 3986 name.
int prefix_length(std::string_view name) {
  const auto separator = [](char c) { return c == '/' || c == '\\'; };
  const int length = static_cast<int>(name.size());
  if (length == 0) return 0;
  const char first = name[0];
  if (first == ':') return -1;
  if (length == 1) return first == '~' ? 2 : separator(first) ? 1 : 0;
  if (first == '~') {
    const std::size_t at = name.find_first_of("/\\", 1);
    return at == std::string_view::npos ? length + 1 : static_cast<int>(at) + 1;
  }
  // charAt(1) == ':' after a first char in the BMP, which Character.toUpperCase may make a drive
  // letter; the prefix as a byte offset.
  const auto [first_point, first_bytes] = first_code_point(name);
  if (first_point <= 0xffff && first_bytes < name.size() && name[first_bytes] == ':') {
    const char32_t drive = java_char::to_upper(first_point);
    if (drive >= U'A' && drive <= U'Z') {
      const std::size_t after = first_bytes + 1;
      if (name.size() == after) return 0;
      return static_cast<int>(separator(name[after]) ? after + 1 : after);
    }
    return first == '/' ? 1 : -1;
  }
  if (!separator(first) || !separator(name[1])) return separator(first) ? 1 : 0;
  const std::size_t unix_at = name.find('/', 2), windows_at = name.find('\\', 2);
  if ((unix_at == std::string_view::npos && windows_at == std::string_view::npos) || unix_at == 2 || windows_at == 2) return -1;
  const std::size_t at = std::min(unix_at, windows_at) + 1;
  const std::string_view host = name.substr(2, at - 3);
  return ipv6_address(host) || rfc3986_host_name(host) ? static_cast<int>(at) : -1;
}

/// FilenameUtils.getFullPath: nothing for a name that isn't valid; a prefix as long as the name
/// or longer is getPrefix's (the name, with a '/' added when the prefix is longer, "~user");
/// with no separator, the prefix; otherwise up to and including the last separator.
std::optional<std::string> java_full_path(std::string_view name) {
  const int prefix = prefix_length(name);
  if (prefix < 0) return std::nullopt;
  const int length = static_cast<int>(name.size());
  if (prefix >= length) return prefix > length ? std::string(name) + '/' : std::string(name);
  const std::size_t last = name.find_last_of("/\\");
  if (last == std::string_view::npos) return std::string(name.substr(0, static_cast<std::size_t>(prefix)));
  return std::string(name.substr(0, last + 1));
}

/// FilenameUtils.getPrefixLength(path) > 0: a root, a drive, a UNC or a home prefix.
bool absolute_library_path(std::string_view path) { return prefix_length(path) > 0; }

/// What ProjectDataUtils.createDomainFolderPath and getDomainFolder make of a folder path: its
/// empty elements skipped.
std::string without_empty_elements(std::string_view path) {
  std::string out = "/";
  for (std::size_t start = 0;;) {
    const std::size_t slash = path.find('/', start);
    const std::string_view element = path.substr(start, slash == std::string_view::npos ? std::string_view::npos : slash - start);
    if (!element.empty()) out = project::join_path(out, element);
    if (slash == std::string_view::npos) return out;
    start = slash + 1;
  }
}

/// A project folder path without its trailing slash, as the project takes it.
std::string as_folder(std::string path) {
  while (path.size() > 1 && path.ends_with('/')) path.pop_back();
  return path.empty() ? "/" : path;
}

/// Loaded.setProjectFolderPath: ending in a slash, "/" for none.
std::string with_slash(std::string path) {
  if (trim(path).empty()) return "/";
  if (!path.ends_with('/')) path += '/';
  return path;
}

/// FSUtilities.mirroredProjectPath: the path's separators Unix ones, under the root, a Windows
/// drive's colon dropped (a project name can't hold one).
std::string mirrored_project_path(std::string_view path) {
  std::string unix(path);
  std::ranges::replace(unix, '\\', '/');
  std::string out = append_path("/", unix);
  if (out.size() >= 3 && out[0] == '/' && std::isalpha(static_cast<unsigned char>(out[1])) != 0 && out[2] == ':') out = "/" + std::string(1, out[1]) + out.substr(3);
  return out;
}

/// FSUtilities.splitPath: String.split("/"), its trailing empty strings dropped.
std::vector<std::string> split_path_elements(std::string_view path) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (true) {
    const std::size_t at = path.find_first_of("/\\", start);
    out.emplace_back(path.substr(start, at == std::string_view::npos ? std::string_view::npos : at - start));
    if (at == std::string_view::npos) break;
    start = at + 1;
  }
  while (!out.empty() && out.back().empty()) out.pop_back();
  return out;
}

/// What Loaded.mirror makes of a library's place on disk, below the library destination folder:
/// a project folder for each directory on the way and a link for each symbolic link (the walk
/// going on from where it points), in the order met, then the folder and name its program is
/// saved as, with its file's own FSRL.
struct Mirror {
  struct Step {
    std::string folder, name;  ///< a folder to make; or a link's folder and name
    std::optional<std::string> target;  ///< a link's: the project path it points to
    bool relative = false, to_folder = false;
  };
  std::vector<Step> steps;
  std::string folder, name;
  std::string fsrl;
};

/// Loaded.mirror for a file on the local file system: "/" and each element of its path in turn.
Result<Mirror> mirror_walk(const std::string& root, const std::string& path) {
  namespace fs = std::filesystem;
  Mirror m;
  std::vector<std::string> elements = split_path_elements(path);
  std::set<std::string> processed;
  std::string current;
  int restarts = 0;
  for (std::size_t i = 0; i < elements.size(); ++i) {
    if (i == 0) {
      if (!elements[0].empty()) return fail(Errc::InvalidArgument, "FSRL '" + path + "' is not absolute!");
      current = "/";
      continue;
    }
    current = append_path(current, elements[i]);
    if (processed.contains(current)) continue;
    std::error_code ec;
    const fs::path on_disk(current);
    const fs::file_status status = fs::symlink_status(on_disk, ec);
    if (ec || !fs::exists(status)) return fail(Errc::NotFound, current + " is gone");
    const std::string parent_dir = on_disk.parent_path().string();
    const std::string parent = as_folder(append_path(root, mirrored_project_path(parent_dir)));
    if (fs::is_symlink(status)) {
      // mirrorLinkInProject: a link to where it points, relative if the symbolic link is.
      const std::string dest = fs::read_symlink(on_disk, ec).string();
      if (ec) return fail(Errc::Io, "can't read the link " + current + ": " + ec.message());
      const bool relative = prefix_length(dest) == 0;  // mirrorLinkInProject: getPrefixLength == 0
      Mirror::Step link;
      link.folder = parent;
      link.name = on_disk.filename().string();
      link.target = mirrored_project_path(relative ? append_path(append_path(root, full_path_of(current)), dest) : append_path(root, dest));
      link.relative = relative;
      link.to_folder = fs::is_directory(on_disk, ec);
      m.steps.push_back(std::move(link));
      std::string followed = fs::path(relative ? append_path(parent_dir, dest) : dest).lexically_normal().string();  // Path.normalize
      if (followed.size() > 1 && followed.ends_with('/')) followed.pop_back();
      std::vector<std::string> fresh = split_path_elements(followed);
      fresh.insert(fresh.end(), elements.begin() + static_cast<std::ptrdiff_t>(i) + 1, elements.end());
      elements = std::move(fresh);
      if (++restarts > 64) return fail(Errc::InvalidArgument, "too many links on the way to " + path);
      i = static_cast<std::size_t>(-1);  // the walk starts again
      continue;
    }
    if (fs::is_directory(status)) {
      const std::string folder = as_folder(append_path(root, mirrored_project_path(current)));
      m.steps.push_back({folder, {}, std::nullopt, false, false});
      processed.insert(current);
      continue;
    }
    m.folder = parent;
    m.name = on_disk.filename().string();
    m.fsrl = "file://" + loaders::fsrl_escape(current);
    return m;
  }
  return fail(Errc::InvalidArgument, "Path did not point to a file!");
}

/// A library name comparator, as a loader gives it.
using NameCompare = std::function<int(std::string_view, std::string_view)>;

/// AbstractLibrarySupportLoader's link to libraries already in the project, then ElfLoader's
/// ExternalSymbolResolver: a needed library found in the search folder, of the same
/// processor, endianness and size, becomes the library's program, and the UNKNOWN library's
/// functions it exports move into it.
class LibraryLinker {
 public:
  LibraryLinker(project::Project& project, const lang::LanguageRegistry& languages, const compat::Profile& profile, loaders::MessageLog& log)
      : project_(project), languages_(languages), profile_(profile), log_(log) {}

  /// A program the load made, as resolveExternalLibraries and ExternalSymbolResolver see it.
  struct Made {
    std::string name;    ///< Loaded.getName
    std::string folder;  ///< ending in a slash
    NewProgram* program = nullptr;
    [[nodiscard]] std::string path() const { return append_path(folder, name); }
  };

  /// The programs the load made, for ExternalSymbolResolver to read in memory: by their folder and
  /// name run together, as addProgramToFixup keys them, so an absolute name's (a mirrored
  /// library's) "//" path matches no library's, and its symbols stay unresolved, as in Ghidra.
  void use_made(const std::vector<Made>& made) {
    for (const Made& m : made) made_[m.folder + m.name] = m.program;
  }

  /// With the mirrored layout: the search paths' own paths, which project lookups take.
  void mirror(std::vector<std::string> search_paths) { mirrored_ = std::move(search_paths); }

  /// The loader's lookupLibraryInFolder looks under a framework's "Versions" (Mach-O's).
  void versioned(bool on) { versioned_ = on; }

  /// A library the load made only for its fixups: Java keeps it in memory, so no project lookup
  /// finds it, though its file is in the project until the import ends.
  void ignore(std::string path) { unkept_.insert(std::move(path)); }

  /// findLibraryInProject. Mirrored: the folder each search path mirrors, the first file there
  /// whose name compares equal. Otherwise an absolute name's folder below the one given, then the
  /// name in it, else the first file whose name compares equal. With match_spec, of the same
  /// processor, endianness and size. Folders are reached through folder links, and what's found
  /// is named by the path it was looked up by.
  std::optional<project::FileEntry> find_in_project(const std::string& library, const std::optional<std::string>& folder, bool match_spec, const std::string& language,
                                                    const NameCompare& compare) {
    if (!folder) return std::nullopt;
    const std::string name(loaders::file_name_of(library));
    // A file of the folder (reached by `where`, really `real`) that `match` takes, unless it's one
    // the load keeps only in memory; named by the path it was looked up by.
    const auto first_in = [&](const std::string& where, const std::string& real, const auto& match) -> std::optional<project::FileEntry> {
      auto files = project_.files(real);
      if (!files) return std::nullopt;
      const auto found = std::ranges::find_if(*files, [&](const project::FileEntry& f) { return match(f) && !unkept_.contains(project::join_path(as_folder(real), f.name)); });
      if (found == files->end()) return std::nullopt;
      project::FileEntry out = *found;
      out.path = project::join_path(as_folder(where), found->name);
      return out;
    };
    const auto in_folder = [&](const std::string& where, bool exact_first) -> std::optional<project::FileEntry> {
      const auto real = project_.real_folder(where);
      if (!real) return std::nullopt;
      if (exact_first) {
        if (auto found = first_in(where, *real, [&](const project::FileEntry& f) { return f.name == name; })) return found;
      }
      // lookupLibraryInFolder; Mach-O's first goes into "Versions"' first folder, if it has one.
      std::string at = as_folder(where), real_at = *real;
      if (const auto names = versioned_ ? project_.folders(real_at) : Result<std::vector<std::string>>(); names && std::ranges::find(*names, "Versions") != names->end()) {
        const std::string versions = project::join_path(real_at, "Versions");
        if (const auto under = project_.folders(versions); under && !under->empty()) {
          at = project::join_path(project::join_path(at, "Versions"), under->front());
          real_at = project::join_path(versions, under->front());
        }
      }
      return first_in(at, real_at, [&](const project::FileEntry& f) { return compare(f.name, name) == 0; });
    };
    if (mirrored_) {
      for (const std::string& path : *mirrored_) {
        const std::string project_path = append_path(append_path(*folder, mirrored_project_path(append_path("/", path))), library);
        auto found = in_folder(as_folder(full_path_of(project_path)), false);
        if (found && (!match_spec || same_architecture(*found, language))) return found;
      }
      return std::nullopt;
    }
    const std::string where = absolute_library_path(library) ? without_empty_elements(append_path(*folder, java_full_path(library).value_or(""))) : *folder;
    auto found = in_folder(where, true);
    if (!found || (match_spec && !same_architecture(*found, language))) return std::nullopt;
    return found;
  }

  /// A project program opened to read, if it opens.
  const program::Program* opened(const std::string& path) {
    const auto* slot = open(path);
    return *slot ? slot->value().get() : nullptr;
  }

  /// resolveExternalLibraries, for one program: each library it names, among what the load made
  /// that's kept, else in the search folders.
  Result<void> link(ProgramView& program, const std::vector<Made>& saveable, const std::vector<std::string>& folders, const std::string& language,
                    const NameCompare& compare) {
    const auto libraries = program.libraries();
    if (libraries.empty() || (libraries.size() == 1 && libraries.front()->stored_name == kUnknownLibrary)) return {};
    log_.append("Linking the External Programs of '" + program.view_name() + "' to imported libraries...");
    const auto set_path = [&](const std::string& name, const std::string& path) {
      auto set = program.apply(changeset::Item{"external_library", {{"name", changeset::Value::text(name)}, {"path", changeset::Value::text(path)}}});
      log_.append(set ? "  [" + name + "] -> [" + path + "] (previously imported)" : "  [" + name + "] -> bad library name");
    };
    for (const program::Symbol* lib : libraries) {
      const std::string name = lib->stored_name;
      if (name == kUnknownLibrary) continue;
      // findLibraryInLoadedList.
      if (const auto match = std::ranges::find_if(saveable, [&](const Made& m) { return compare(m.name, name) == 0; }); match != saveable.end()) {
        set_path(name, match->path());
        continue;
      }
      bool found = false;
      for (const std::string& folder : folders) {
        const auto file = find_in_project(name, folder, false, language, compare);
        if (!file) continue;
        if (same_architecture(*file, language)) {
          set_path(name, file->path);
        } else {
          log_.append("  [" + name + "] -> found wrong architecture");
        }
        found = true;
        break;
      }
      if (!found) log_.append("  [" + name + "] -> not found in project");
    }
    log_.append("------------------------------------------------\n");
    return {};
  }

  /// ExternalSymbolResolver.fixUnresolvedExternalSymbols and logInfo(short), for one program.
  Result<void> resolve(ProgramView& program, const std::string& path) {
    const program::SymbolTable& symbols = program.listing().symbols();
    std::optional<std::int64_t> unknown;
    for (const program::Symbol* lib : program.libraries()) {
      if (lib->stored_name == kUnknownLibrary) unknown = lib->id;
    }
    // getUnresolvedExternalFunctionIds: the UNKNOWN library's functions, but default-named ones.
    struct Unresolved {
      std::int64_t id;
      std::string name, imported, address;
    };
    std::vector<Unresolved> unresolved;
    if (unknown) {
      for (const program::Symbol& s : symbols.all()) {
        if (s.parent != *unknown || symbols.type_name(s) != "Function" || symbols.source_name(s.source) == "DEFAULT") continue;
        unresolved.push_back({s.id, symbols.name(s), s.ext_original_name.value_or(symbols.name(s)), program::ghidra_address_string(s.address)});
      }
    }
    const std::size_t total = unresolved.size();
    if (total == 0) return {};
    struct Lib {
      std::string name;
      std::optional<std::string> path, problem;
      std::size_t resolved = 0;
    };
    std::vector<Lib> libs;
    for (const program::Symbol* lib : program.libraries()) libs.push_back({lib->stored_name, lib->library_path, std::nullopt, 0});
    for (Lib& lib : libs) {
      if (!lib.path) continue;
      const auto exported = exports(*lib.path, lib.problem);
      if (!exported) continue;
      for (auto it = unresolved.begin(); it != unresolved.end();) {
        if (!exported->contains(it->imported)) {
          ++it;
          continue;
        }
        auto moved = program.apply(changeset::Item{"move", {{"address", changeset::Value::text(it->address)},
                                                            {"name", changeset::Value::text(it->name)},
                                                            {"namespace", changeset::Value::text(lib.name)}}});
        if (!moved) {
          log_.append("Error setting external symbol namespace for " + it->name);
          ++it;
          continue;
        }
        ++lib.resolved;
        it = unresolved.erase(it);
      }
    }
    const bool changed = unresolved.size() != total;
    const bool configured = std::ranges::any_of(libs, [](const Lib& l) { return l.problem || l.path; });
    if (!changed && !configured) {
      log_.append("Resolving External Symbols of [" + path + "] - " + std::to_string(total) + " unresolved symbols, no external libraries configured - skipping");
      return {};
    }
    log_.append("Resolving External Symbols of [" + path + "] - Summary");
    log_.append("\t" + std::to_string(total - unresolved.size()) + " external symbols resolved, " + std::to_string(unresolved.size()) + " remain unresolved");
    for (const Lib& lib : libs) {
      if (lib.name == kUnknownLibrary) continue;
      const std::string shown = lib.path.value_or("missing");
      if (lib.problem) {
        log_.append("\t[" + lib.name + "] -> " + shown + ", " + *lib.problem);
      } else if (lib.path) {
        log_.append("\t[" + lib.name + "] -> " + shown + ", " + std::to_string(lib.resolved) + " new symbols resolved");
      } else {
        log_.append("\t[" + lib.name + "] -> " + shown);
      }
    }
    return {};
  }

  /// matchSupportedLoadSpec: the first three parts of the language ids (processor, endianness, size).
  bool same_architecture(const project::FileEntry& file, const std::string& language) {
    const auto opened = open(file.path);
    if (!*opened) return false;
    const auto parts = [](const std::string& id) {
      std::vector<std::string> out;
      for (std::size_t at = 0; out.size() < 3;) {
        const std::size_t colon = id.find(':', at);
        out.push_back(id.substr(at, colon == std::string::npos ? colon : colon - at));
        if (colon == std::string::npos) break;
        at = colon + 1;
      }
      return out;
    };
    const auto a = parts((**opened)->language_id()), b = parts(language);
    return a.size() >= 3 && b.size() >= 3 && a == b;
  }

 private:
  /// getLibraryProgram's cache: a project program opened to read, or what stopped it.
  const std::optional<std::unique_ptr<program::Program>>* open(const std::string& path) {
    if (const auto it = opened_.find(path); it != opened_.end()) return &it->second;
    auto& slot = opened_[path];
    // projectData.getFile, through folder links, and a program link opened as what it points to.
    auto program = open_library_program(project_.real_file(path), path, languages_, profile_);
    if (!program) {
      problems_[path] = program.error().message;
      return &slot;
    }
    slot = std::move(*program);
    return &slot;
  }
  /// isExportedSymbol: a label or function of that name in the global namespace, at an external
  /// entry point.
  std::optional<std::set<std::string>> exports(const std::string& path, std::optional<std::string>& problem) {
    if (const auto it = exports_.find(path); it != exports_.end()) return it->second;
    if (const auto it = made_.find(path); it != made_.end()) {
      const program::SymbolTable& symbols = it->second->model().symbols();
      const std::vector<program::Address> listed = it->second->model().entry_points();
      const std::set<program::Address> entries(listed.begin(), listed.end());
      std::set<std::string> out;
      for (const program::Symbol& s : symbols.all()) {
        const std::string type = symbols.type_name(s);
        if (s.parent != 0 || (type != "Label" && type != "Function") || !entries.contains(s.address)) continue;
        out.insert(symbols.name(s));
      }
      return exports_[path] = std::move(out);
    }
    const auto opened = open(path);
    if (!*opened) {
      if (const auto it = problems_.find(path); it != problems_.end()) problem = it->second;
      return std::nullopt;
    }
    auto names = exported_names(***opened);
    if (!names) {
      problem = names.error().message;
      return std::nullopt;
    }
    return exports_[path] = std::move(*names);
  }

  std::optional<std::vector<std::string>> mirrored_;
  bool versioned_ = false;
  std::set<std::string> unkept_;
  project::Project& project_;
  const lang::LanguageRegistry& languages_;
  const compat::Profile& profile_;
  loaders::MessageLog& log_;
  std::map<std::string, std::optional<std::unique_ptr<program::Program>>> opened_;
  std::map<std::string, std::string> problems_;
  std::map<std::string, std::set<std::string>> exports_;
  std::map<std::string, const NewProgram*> made_;
};

/// Where Loaded.save puts a program: the name's FilenameUtils.getFullPath is folders below the
/// import's folder (and a library's own), and its getName the file's (a file named with ':', '|' or
/// '\\' has them as '/', as getPreferredFileName makes it); a library's name was split already.
std::pair<std::string, std::string> program_destination(const std::string& import_folder, const std::string& own_folder, const std::string& name, bool split) {
  const std::string base = own_folder.empty() ? import_folder : project::join_path(import_folder, own_folder);
  std::string folder = without_empty_elements(split ? append_path(with_slash(base), java_full_path(name).value_or("")) : base);
  std::string file = split ? std::string(loaders::file_name_of(name)) : name;
  return {std::move(folder), std::move(file)};
}

/// Makes the programs a load asks for, in memory: Loaded.save puts them in the project after it.
class Factory final : public loaders::ProgramFactory {
 public:
  Factory(project::Project& project, const ImportRequest& request, const lang::LanguageRegistry& languages, const compat::Profile& profile,
          const db::StoreOptions& store, std::string_view loader, loaders::MessageLog& log, const loaders::ByteProvider& provider)
      : project_(&project), request_(request), languages_(languages), profile_(profile), store_(store), loader_(loader), log_(log), provider_(provider),
        scratch_(std::filesystem::temp_directory_path() / "geryon-unsaved-import") {}
  /// Programs in memory only, for a trial load: `scratch` is their item directory, never saved to.
  Factory(std::filesystem::path scratch, const ImportRequest& request, const lang::LanguageRegistry& languages, const compat::Profile& profile,
          const db::StoreOptions& store, std::string_view loader, loaders::MessageLog& log, const loaders::ByteProvider& provider)
      : request_(request), languages_(languages), profile_(profile), store_(store), loader_(loader), log_(log), provider_(provider),
        scratch_(std::move(scratch)) {}
  /// Loads running at once share the project: what changes it takes this lock.
  void share(std::mutex* lock) { lock_ = lock; }

  Result<loaders::ProgramSink*> create(const loaders::ProgramIdentity& identity) override {
    std::unique_lock<std::mutex> held;
    if (lock_ != nullptr) held = std::unique_lock(*lock_);
    const lang::LanguageDescription* d = languages_.find(identity.language);
    if (d == nullptr) return fail(Errc::NotFound, "no language " + identity.language);
    // Loaded.save: the name's FilenameUtils.getFullPath is folders below the import's folder, and
    // its getName the file's (a file named with ':', '|' or '\' has them as '/', as
    // getPreferredFileName makes it). A library's name was split already.
    const auto [folder, file_name] = program_destination(request_.folder, identity.folder, identity.name, split_name_);
    const std::string path = project::join_path(folder, file_name);
    // getProgramNameFromSourceData: the program is named for its file, the project's file for the
    // import's name.
    std::string name = identity.name;
    if (const std::string& fsrl = provider_.fsrl(); !fsrl.empty()) name = fsrl_unescape(fsrl.substr(fsrl.find_last_of('/') + 1));
    auto store = edit::create_program_database({name, d->id, d->version, identity.compiler_spec}, profile_, now_millis());
    if (!store) return std::unexpected(store.error());
    auto database = db::Database::open(*store);
    if (!database) return std::unexpected(database.error());
    auto program = program::Program::open(std::move(*database), name, languages_, profile_);
    if (!program) return std::unexpected(program.error());
    // The program is in memory until its save (Loaded.save): the folders and the file are made
    // then, after the load, its log and the conflict check; its item directory till then is one
    // nothing writes to.
    project::FileEntry pending;
    pending.path = path;
    pending.name = file_name;
    pending.item.data_dir = scratch_ / std::to_string(made_.size());
    // A name the project can't hold fails at the save, once the load and its log are done.
    Result<void> holdable = project_ != nullptr ? project::check_folder_path(folder) : Result<void>();
    if (holdable && project_ != nullptr) holdable = project::check_item_name(file_name);
    made_.push_back(std::make_unique<NewProgram>(path, identity, name));
    made_.back()->destination(folder, file_name);
    if (!holdable) made_.back()->unsaveable(holdable.error());
    if (auto r = made_.back()->open(pending, std::move(*program), store_, loader_, log_, provider_); !r) return std::unexpected(r.error());
    return made_.back().get();
  }

  [[nodiscard]] std::vector<std::unique_ptr<NewProgram>>& made() { return made_; }
  /// The programs are named by a file name, their folder already the request's (a library's).
  void name_is_file() { split_name_ = false; }

 private:
  project::Project* project_ = nullptr;
  const ImportRequest& request_;
  const lang::LanguageRegistry& languages_;
  const compat::Profile& profile_;
  const db::StoreOptions& store_;
  std::string loader_;
  loaders::MessageLog& log_;
  const loaders::ByteProvider& provider_;
  std::filesystem::path scratch_;
  std::vector<std::unique_ptr<NewProgram>> made_;
  bool split_name_ = true;
  std::mutex* lock_ = nullptr;
};


// --- library loading (AbstractLibrarySupportLoader) ------------------------------------------

/// LibrarySearchPath: a directory on the local file system, or one in a native container.
struct SearchPath {
  std::shared_ptr<const loaders::Container> container;
  std::string path;  ///< absolute, or in the container ("" for its root)
};

/// An FSRL part's path, its "?MD5=…" query left off.
std::string fsrl_path(std::string_view part) { return fsrl_unescape(part.substr(0, part.find('?'))); }

/// LibrarySearchPathManager.getLibraryFsrlList, then getLibrarySearchPaths: "." is the imported
/// file's directory, a file:// FSRL a local path or a native container's, anything else an
/// absolute path that exists; a local file a native file system opens is searched as its root.
std::vector<SearchPath> resolve_search_paths(const std::vector<std::string>& list, const loaders::ByteProvider& primary, loaders::MessageLog& log,
                                             const std::function<bool(const loaders::ByteProvider&)>& valid = nullptr) {
  std::vector<SearchPath> out;
  for (const std::string& raw : list) {
    const std::string entry(trim(raw));
    std::filesystem::path local;
    std::optional<std::string> inside;
    std::error_code ec;
    std::string nested_type;
    // A search path in a common container: the container and the folder in it, as the
    // FSRL names them, nested ones too.
    const auto in_archive = [&](const std::string& fsrl, const std::string& what) {
      auto located = loaders::locate_fsrl(fsrl);
      if (!located || located->containers.empty() || located->entry == nullptr || !located->entry->directory) {
        log.append("Skipping search path " + what + ": " + (located ? std::string("not a folder in a container") : located.error().message));
        return;
      }
      out.push_back({located->containers.back(), located->entry->path == "/" ? std::string() : located->entry->path});
    };
    if (entry == ".") {
      if (primary.path().empty()) {
        // A container's file: its own folder in the container (LibrarySearchPathManager's ".").
        const std::string fsrl = primary.qualified_fsrl();
        const std::size_t bar = fsrl.rfind('|');
        const std::size_t colon = bar == std::string::npos ? std::string::npos : fsrl.find("://", bar);
        const std::string type = colon == std::string::npos ? std::string() : fsrl.substr(bar + 1, colon - bar - 1);
        if (colon == std::string::npos || type == "coff" || type == "dyldcachev1") {
          log.append("Skipping '.' search path: " + primary.fsrl() + " isn't a local file");
          continue;
        }
        const std::string member = fsrl_unescape(fsrl.substr(colon + 3, fsrl.find('?', colon) - colon - 3));
        const std::string folder = member.substr(0, member.rfind('/'));
        in_archive(fsrl.substr(0, colon + 3) + loaders::fsrl_escape(folder.empty() ? "/" : folder), ".");
        continue;
      }
      local = primary.path().parent_path();
    } else if (entry.starts_with("file://")) {
      const std::string_view rest = std::string_view(entry).substr(7);
      const std::size_t bar = rest.find('|');
      local = fsrl_path(rest.substr(0, bar));
      if (bar != std::string_view::npos) {
        // getRefdFile: the file system the FSRL names, mounted as that type (no probe), and the
        // path in it. COFF archives and dyld caches are native, and the common containers.
        const std::string_view nested = rest.substr(bar + 1);
        const std::size_t colon = nested.find("://");
        nested_type = colon == std::string_view::npos ? std::string() : std::string(nested.substr(0, colon));
        if (nested_type != "coff" && nested_type != "dyldcachev1") {
          in_archive(entry, entry);
          continue;
        }
        if (nested.find('|') != std::string_view::npos) {
          log.append("Skipping search path " + entry + ": no native file system for it");
          continue;
        }
        inside = fsrl_path(nested.substr(colon + 3));
      }
    } else {
      // Not an FSRL: an absolute path that exists, else nothing.
      const std::filesystem::path path(entry);
      if (!path.is_absolute() || !std::filesystem::exists(path, ec)) continue;
      local = path;
    }
    if (inside || std::filesystem::is_regular_file(local, ec)) {
      // It might be a container to look inside of: an archive, or a dyld shared cache the
      // loader takes (isValidSearchPath; a file that won't open is assumed valid).
      auto provider = loaders::ByteProvider::open(local);
      if (provider && valid && !inside && !valid(*provider)) continue;
      std::optional<loaders::Container> container;
      if (provider && !inside) container = loaders::probe_container(*provider, true, &log);
      if (provider && inside && nested_type == "coff") container = loaders::probe_container(*provider);
      if (provider && inside && nested_type == "dyldcachev1") {
        try {
          container = loaders::mount_dyld_cache(*provider, false);
        } catch (const loaders::IoError& e) {
          log.append(e.what());
          continue;
        }
      }
      if (container && inside) {
        // getRefdFile's lookup: by exact names, else not found.
        if (container->lookup(*inside, [](std::string_view a, std::string_view b) { return a.compare(b); }) == nullptr) {
          log.append("File [" + *inside + "] not found in filesystem [" + container->root_fsrl() + "]");
          continue;
        }
      }
      if (container) {
        out.push_back({std::make_shared<const loaders::Container>(std::move(*container)), inside.value_or("")});
        continue;
      }
      if (inside) {
        log.append("Skipping search path " + entry + ": " + local.string() + " isn't an archive");
        continue;
      }
    }
    if (!std::filesystem::exists(local, ec)) {
      log.append("File not found: " + local.string());
      continue;
    }
    out.push_back({nullptr, local.string()});
  }
  return out;
}

/// LocalFileSystem.findInDir: the name itself if it's there, else the first file whose name
/// compares equal, by path.
std::optional<std::filesystem::path> find_in_dir(const std::filesystem::path& dir, const std::string& name, const NameCompare& compare) {
  std::error_code ec;
  const std::filesystem::path exact = dir / name;
  if (std::filesystem::exists(exact, ec) && compare(name, name) == 0) return exact;
  std::vector<std::filesystem::path> candidates;
  for (const std::filesystem::directory_entry& e : std::filesystem::directory_iterator(dir, ec)) {
    const std::string found = e.path().filename().string();
    if (compare(name, found) != 0) continue;
    if (found == name) return e.path();
    candidates.push_back(e.path());
  }
  if (candidates.empty()) return std::nullopt;
  return *std::ranges::min_element(candidates, {}, [](const std::filesystem::path& p) { return p.string(); });
}

/// LocalFileSystem.lookup(path, comparator): each part of an absolute path found in its parent.
std::optional<std::filesystem::path> local_lookup(const std::string& path, const NameCompare& compare) {
  std::filesystem::path f(path);
  if (!f.is_absolute()) f = std::filesystem::absolute(f);
  std::filesystem::path at = f.root_path();
  for (const std::filesystem::path& part : f.relative_path()) {
    const std::string name = part.string();
    if (name.empty()) continue;  // a slash at the end
    const auto found = find_in_dir(at, name, compare);
    if (!found) return std::nullopt;
    at = *found;
  }
  return at;
}

/// A file a library might be: a local one, or a container's.
struct Candidate {
  std::filesystem::path file;
  std::shared_ptr<const loaders::Container> container;
  const loaders::Container::Entry* entry = nullptr;

  [[nodiscard]] Result<loaders::ByteProvider> open() const {
    if (container) return container->open(*entry);
    return loaders::ByteProvider::open(file);
  }
  [[nodiscard]] std::string shown() const { return container ? container->fsrl(*entry) : "file://" + loaders::fsrl_escape(file.string()); }
};

/// lookupLibraryInFs: the library by the loader's comparator in a search path's file system (a
/// container's, else the local one), if it isn't a folder. Mach-O's, failing that, looks through
/// the folder it names: into a "Versions" folder's first version (looking there the same way),
/// else for the name itself.
std::optional<Candidate> lookup_library(const std::shared_ptr<const loaders::Container>& c, const std::string& library, const NameCompare& compare, bool versioned) {
  std::error_code ec;
  if (c) {
    if (const loaders::Container::Entry* e = c->lookup(library, compare); e != nullptr && !e->directory) return Candidate{{}, c, e};
  } else if (const auto found = local_lookup(library, compare); found && !std::filesystem::is_directory(*found, ec)) {
    return Candidate{*found, nullptr, nullptr};
  }
  if (!versioned) return std::nullopt;
  struct Item {
    Candidate file;
    std::string name;
    bool directory = false;
  };
  // getListing: a container's in its order; a local folder's as listFiles gives it (none for a
  // link), its files, folders and links.
  const auto listing = [&](const Item& dir) {
    std::vector<Item> out;
    if (c) {
      for (const std::size_t i : dir.file.entry->listing) out.push_back({{{}, c, &c->entry(i)}, c->entry(i).name, c->entry(i).directory});
      return out;
    }
    if (!std::filesystem::is_directory(dir.file.file, ec) || std::filesystem::is_symlink(dir.file.file, ec)) return out;
    for (const std::filesystem::directory_entry& e : std::filesystem::directory_iterator(dir.file.file, ec)) {
      const bool directory = std::filesystem::is_directory(e.path(), ec);
      if (!directory && !std::filesystem::is_regular_file(e.path(), ec) && !std::filesystem::is_symlink(e.path(), ec)) continue;
      out.push_back({{e.path(), nullptr, nullptr}, e.path().filename().string(), directory});
    }
    return out;
  };
  // fs.lookup(parent), by exact names: new File(path) drops a trailing separator, so a parent
  // that's a link is the link (and lists nothing).
  const std::string parent = full_path_of(library);
  const std::string name(loaders::file_name_of(library));
  std::optional<Item> dir;
  if (c) {
    if (const loaders::Container::Entry* e = c->lookup(parent, [](std::string_view a, std::string_view b) { return a.compare(b); })) dir = Item{{{}, c, e}, e->name, e->directory};
  } else {
    std::string trimmed = parent;
    while (trimmed.size() > 1 && (trimmed.back() == '/' || trimmed.back() == '\\')) trimmed.pop_back();
    if (const std::filesystem::path f = std::filesystem::absolute(trimmed, ec); std::filesystem::is_symlink(f, ec) || std::filesystem::exists(f, ec)) {
      dir = Item{{f, nullptr, nullptr}, f.filename().string(), std::filesystem::is_directory(f, ec)};
    }
  }
  if (!dir) return std::nullopt;
  for (const Item& file : listing(*dir)) {
    if (file.directory && file.name == "Versions") {
      const std::vector<Item> versions = listing(file);
      if (!versions.empty() && versions.front().directory) {
        return lookup_library(c, append_path(append_path(append_path(parent, "Versions"), versions.front().name), name), compare, versioned);
      }
    } else if (file.directory) {
      continue;
    }
    if (file.name == name) return file.file;
  }
  return std::nullopt;
}

/// findLibraryOnDisk: the library under each search path, then an absolute one where it says.
std::vector<Candidate> find_on_disk(const std::string& library, const std::vector<SearchPath>& paths, const NameCompare& compare, bool versioned,
                                    loaders::MessageLog& log) {
  std::vector<Candidate> out;
  for (const SearchPath& sp : paths) {
    if (auto found = lookup_library(sp.container, append_path(sp.path, library), compare, versioned)) out.push_back(std::move(*found));
  }
  if (out.empty() && absolute_library_path(library)) {
    if (library.starts_with("\\\\")) {
      log.append("Skipping library '" + library + "' with UNC path");
      return out;
    }
    if (std::ranges::any_of(library, [](char c) { return static_cast<unsigned char>(c) < 0x20 || c == 0x7f; })) {
      log.append("Skipping library '" + library + "' that contains control characters");
      return out;
    }
    if (auto found = lookup_library(nullptr, library, compare, versioned)) out.push_back(std::move(*found));
  }
  return out;
}

/// What a load made and holds until it's saved (Loaded): the name it's known by (a path, for an
/// absolute library name), the folder it goes in, and whether it's only there for the fixups.
struct Loaded {
  std::unique_ptr<ImportRequest> request;
  std::unique_ptr<loaders::ByteProvider> provider;
  std::unique_ptr<loaders::MessageLog> log;  ///< its load's, merged into the import's in order
  std::size_t merged = 0;                    ///< the lines of it merged so far
  std::unique_ptr<Factory> factory;
  std::string name;
  std::string folder;  ///< getProjectFolderPath: ending in a slash
  bool temporary = false;
  loaders::LoadSpec spec;
  std::optional<Mirror> mirror;  ///< with the mirrored layout: where it goes, and what's made on the way
  bool existing = false;         ///< mirrored onto a file that's there: loaded, but not saved
  std::string fsrl;              ///< the FSRL it was found by, as Java prints it

  [[nodiscard]] NewProgram& program() const { return *factory->made().front(); }
  /// What its log says that the import's doesn't yet.
  void merge_into(loaders::MessageLog& into) {
    for (; merged < log->lines().size(); ++merged) into.append(log->lines()[merged]);
  }
};



// --- PE ordinal lookup (AbstractOrdinalSupportLoader) ---------------------------------------


/// LibrarySymbolTable.pseudoDisassemble: PseudoDisassembler.followSubFlows from an export, up to
/// 4000 instructions, for a "ret" or "retf" (its operand the purge, which ends it) and for a
/// computed jump through data with an external reference (a forward).
void pseudo_purge(NewProgram& library, program::Address entry, int& purge, std::optional<std::string>& forward_library, std::optional<std::string>& forward_symbol) {
  listing::ListingModel& model = library.model();
  const program::SymbolTable& symbols = model.symbols();
  const program::AddressSpace* space = entry.space;
  // An export starting with a pointer's worth of zeros isn't code.
  const int pointer = space->pointer_size();
  const auto bytes = library.read({space->name, entry.offset}, static_cast<std::size_t>(pointer));
  if (!bytes || std::ranges::all_of(*bytes, [](std::byte b) { return b == std::byte{0}; })) return;
  std::map<std::uint64_t, std::uint64_t> body;  // start, end
  const auto in_body = [&](std::uint64_t a) {
    auto it = body.upper_bound(a);
    return it != body.begin() && std::prev(it)->second >= a;
  };
  std::vector<std::uint64_t> targets, untried;
  const auto next_target = [&]() -> std::optional<std::uint64_t> {
    for (auto it = untried.begin(); it != untried.end(); ++it) {
      if (!in_body(*it)) {
        const std::uint64_t a = *it;
        untried.erase(it);
        return a;
      }
    }
    return std::nullopt;
  };
  program::InstructionReader& reader = model.instruction_reader();
  std::optional<std::uint64_t> target = entry.offset;
  for (int i = 0; target && i < 4000; ++i) {
    const program::Address here{space, *target};
    auto parsed = reader.parse(here, reader.context_at(here), false);
    if (!parsed) return;  // an unknown instruction: process(null) ends it
    const program::Instruction& ins = parsed->instruction;
    const program::FlowTypeInfo flow = program::flow_type_info(ins.flow_type());
    if (flow.terminal) {
      const std::string mnemonic = to_lower(ins.mnemonic);
      if (mnemonic == "ret" || mnemonic == "retf") {
        purge = 0;
        if (!ins.op_scalar.empty() && ins.op_scalar[0]) {
          purge = static_cast<int>(ins.op_scalar[0]->signed_value());
          forward_library.reset();
          forward_symbol.reset();
          return;
        }
      }
    }
    if (flow.jump && flow.computed) {
      // The jump's first reference, to data whose first reference is external: a pseudo
      // instruction's getReferencesFrom is the program's stored references at its address (none
      // from code a loader has just made).
      std::optional<program::Address> to;
      if (const auto stored = model.references_from(here); !stored.empty()) to = stored.front().to;
      if (to && model.defined_data().contains(*to)) {
        const auto refs = model.references_from(*to);
        if (!refs.empty() && refs.front().to.space != nullptr && refs.front().to.space->type == program::SpaceType::External) {
          const auto there = model.symbols_at(refs.front().to);
          if (const program::Symbol* ext = there.empty() ? nullptr : symbols.find(there.front().id)) {
            forward_symbol = symbols.name(*ext);
            for (const program::Symbol* ns = symbols.find(ext->parent); ns != nullptr; ns = symbols.find(ns->parent)) {
              if (symbols.type_name(*ns) == "Library") {
                forward_library = ns->stored_name;
                break;
              }
            }
          }
        }
      }
    }
    const std::uint64_t end = *target + static_cast<std::uint64_t>(std::max(ins.length, 1)) - 1;
    body[*target] = end;
    std::optional<std::uint64_t> next;
    if (flow.fall) {
      next = end + 1;
    } else {
      if (std::ranges::find(targets, end + 1) != targets.end()) {
        next = end + 1;
      } else if (flow.jump) {
        for (const program::Address& f : parsed->flows) {
          if (!in_body(f.offset)) {
            next = f.offset;
            break;
          }
        }
      }
      if (!next) next = next_target();
    }
    if (flow.jump) {
      for (const program::Address& f : parsed->flows) {
        targets.push_back(f.offset);
        untried.push_back(f.offset);
      }
    }
    target = next;
  }
}

/// LibrarySymbolTable(Program): the loaded library's exports, by its Ordinal_ symbols at external
/// entry points, each named for the label before it there, its purge from its function, else
/// forwarded through the data's external reference, else from pseudo-disassembly.
ordinals::Table table_of(NewProgram& library, ordinals::Lookup& lookup, int size) {
  const std::string location = library.info("Executable Location").value_or(library.name());
  ordinals::Table table(std::string(loaders::file_name_of(location)), size);
  const ordinals::Hints hints = lookup.hints(table.name, size);
  const listing::ListingModel& model = std::as_const(library).model();
  const program::SymbolTable& symbols = model.symbols();
  const std::vector<program::Address> listed = model.entry_points();
  const std::set<program::Address> entries(listed.begin(), listed.end());
  std::vector<const program::Symbol*> named;
  std::map<program::Address, std::vector<const program::Symbol*>> by_address;
  for (const program::Symbol& s : symbols.all()) {
    if (symbols.name(s).starts_with("Ordinal_")) named.push_back(&s);
    by_address[s.address].push_back(&s);
  }
  std::ranges::stable_sort(named, {}, [&](const program::Symbol* s) { return symbols.name(*s); });
  for (const program::Symbol* sym : named) {
    if (symbols.parent_namespace(*sym) != 0 || !entries.contains(sym->address)) continue;
    const std::string ordinal_name = symbols.name(*sym);
    const int ordinal = ordinals::ordinal_value(ordinal_name);
    if (ordinal == -1) continue;
    std::string real = ordinal_name;
    // SymbolManager.getSymbols(Address): by id, the primary swapped into the first slot.
    std::vector<const program::Symbol*> at = by_address[sym->address];
    std::ranges::sort(at, {}, &program::Symbol::id);
    for (std::size_t i = at.size(); i-- > 1;) {
      if (symbols.primary(*at[i])) {
        std::swap(at[0], at[i]);
        break;
      }
    }
    for (std::size_t i = 0; i < at.size(); ++i) {
      if (symbols.name(*at[i]) != ordinal_name) continue;
      if (i > 0 && !symbols.name(*at[i - 1]).starts_with("Ordinal_")) real = symbols.name(*at[i - 1]);
      break;
    }
    ordinals::Export e;
    e.ordinal = ordinal;
    e.name = real;
    e.comment = hints.attribute(ordinal, real, "COMMENT").value_or("");
    int purge = -1;
    if (const program::Function* f = model.function_at(sym->address)) purge = f->purge;
    if (purge == -1 || purge > 128 || purge < -128) {
      if (model.defined_data().contains(sym->address)) {
        // The data's first reference, if external: its location's label, in its library.
        const auto refs = model.references_from(sym->address);
        if (!refs.empty() && refs.front().to.space != nullptr && refs.front().to.space->type == program::SpaceType::External) {
          const auto there = model.symbols_at(refs.front().to);
          if (const program::Symbol* ext = there.empty() ? nullptr : symbols.find(there.front().id)) {
            e.forward_symbol = symbols.name(*ext);
            for (const program::Symbol* ns = symbols.find(ext->parent); ns != nullptr; ns = symbols.find(ns->parent)) {
              if (symbols.type_name(*ns) == "Library") {
                e.forward_library = ns->stored_name;
                break;
              }
            }
          }
        }
      }
    }
    if ((purge == -1 || purge > 128 || purge < -128) && (!e.forward_library || e.forward_library->empty()) && library.executable(sym->address)) {
      pseudo_purge(library, sym->address, purge, e.forward_library, e.forward_symbol);
    }
    e.purge = purge;
    e.no_return = hints.attribute(ordinal, real, "NO_RETURN") == std::optional<std::string>("y");
    table.add(std::move(e));
  }
  return table;
}

/// AbstractOrdinalSupportLoader.processLibrary: an .exports file for a loaded library that has
/// none.
void process_ordinal_library(NewProgram& library, const std::string& name, const loaders::ByteProvider& provider, const std::string& fsrl,
                             ordinals::Lookup& lookup, int size, loaders::MessageLog& log) {
  if (const auto existing = lookup.existing(name, ".exports", size)) {
    log.append("Using existing exports file: " + existing->string());
    // getLocalFile: a library read from the local file system, not from a container.
    const bool local = !provider.path().empty() && provider.fsrl().find('|') == std::string::npos;
    if (local && !lookup.exact_match(provider.path(), size)) log.append("WARNING: Existing exports file may not be an exact match.");
    return;
  }
  const std::string format = library.info("Executable Format").value_or("");
  const std::string company = to_lower(library.info("PE Property[CompanyName]").value_or(""));
  const std::string version = library.info("PE Property[FileVersion]").value_or("");
  const bool keep = format != "Portable Executable (PE)" || company.find("microsoft") != std::string::npos;
  auto file = lookup.create(table_of(library, lookup, size), library.name(), size, keep, library.info("Executable Location").value_or(""), version);
  if (file) {
    log.append("Created exports file: " + file->string());
  } else {
    log.append("Unable to create exports file for " + fsrl + ": " + file.error().message);
  }
}

/// applyLibrarySymbols and applyImports for a program kept: its own Ordinal_ symbols named when
/// it's a library whose table's version matches, and what it imports by ordinal named from the
/// libraries' tables, a 32-bit one's purge and no-return set on its external function.
Result<void> apply_ordinals(ProgramView& program, ordinals::Lookup& lookup, int size, loaders::MessageLog& log) {
  const auto item = [](std::string op, changeset::Value::Object fields) {
    changeset::Item i{std::move(op), std::move(fields)};
    i.source = changeset::Source::Imported;
    return i;
  };
  // applyLibrarySymbols: isVersionMatch reads "ProductVersion", which a PE's properties don't
  // name that way, so only a table of a program that has one applies.
  const std::string location = program.view_info("Executable Location").value_or("");
  ordinals::Table* own = lookup.table(loaders::file_name_of(location), size, &log);
  if (own == nullptr) own = lookup.table(program.view_name(), size, &log);
  if (own != nullptr) {
    const auto alias_free = [](std::string v) {
      if (const std::size_t paren = v.find('('); paren != std::string::npos) v.resize(paren);
      return std::string(trim(v));
    };
    const auto program_version = program.view_info("ProductVersion");
    if (program_version && to_lower(alias_free(*program_version)) != to_lower(alias_free(own->version))) {
      log.append("Library version mismatch in .exports file for " + program.view_name());
      log.append("   expected " + alias_free(*program_version) + " but was " + alias_free(own->version));
    }
    (void)program_version;  // applying the names themselves waits for a program with a match
  }
  // applyImports.
  const program::SymbolTable& symbols = program.listing().symbols();
  for (const program::Symbol* lib : program.libraries()) {
    const std::string lib_name = lib->stored_name;
    ordinals::Table* table = lookup.table(lib_name, size, &log);
    // getExternalLocations: the library's locations by id, as its namespace index holds them.
    std::vector<std::tuple<std::int64_t, std::string, std::string>> located;  // id, label, EXTERNAL address
    for (const program::Symbol& s : symbols.all()) {
      if (s.parent != lib->id) continue;
      const std::string type = symbols.type_name(s);
      if (type != "Label" && type != "Function") continue;
      located.emplace_back(s.id, symbols.name(s), program::ghidra_address_string(s.address));
    }
    std::ranges::sort(located);
    for (auto& [id, label, address] : located) {
      if (table == nullptr) continue;
      ordinals::Export* e = table->by_name(label);
      if (e == nullptr) {
        const int ordinal = ordinals::ordinal_value(label);
        if (ordinal == -1) continue;
        e = table->by_ordinal(ordinal);
        if (e == nullptr) {
          const auto file = lookup.existing(lib_name, ".exports", size);
          log.append("Unable to locate symbol [" + label + "] in [" + (file ? file->string() : std::string("null")) + "]. Please verify the version is correct.");
          continue;
        }
        if (auto r = program.apply(item("rename", {{"address", changeset::Value::text(address)}, {"name", changeset::Value::text(label)},
                                                   {"new_name", changeset::Value::text(e->name.value_or(""))}}));
            !r) {
          log.append("Error creating label: " + r.error().message);
        }
      }
      const int purge = lookup.purge(*e, size);
      if (purge == -1 || purge < -1024 || purge > 1024 || size > 32) continue;
      auto function = program.apply(item("external_location_function", {{"address", changeset::Value::text(address)}}));
      if (!function) return std::unexpected(function.error());
      if (auto r = program.apply(item("function_purge", {{"entry", changeset::Value::text(address)}, {"purge", changeset::Value::integer(purge)}})); !r) {
        return std::unexpected(r.error());
      }
      if (lookup.no_return(*e, size)) {
        if (auto r = program.apply(item("function_flag", {{"entry", changeset::Value::text(address)}, {"flag", changeset::Value::text("noreturn")}, {"on", changeset::Value::boolean(true)}}));
            !r) {
          return std::unexpected(r.error());
        }
      }
    }
  }
  return {};
}


// --- Mach-O re-exports (MachoLoader.reexport) -----------------------------------------------

/// SymbolUtilities.replaceInvalidChars(name, true): what can't be in a name becomes '_'.
std::string replace_invalid_chars(const compat::Profile& profile, const std::string& s) {
  const auto invalid = [&](std::int32_t cp) {
    const auto& ranges = profile.symbol_name_invalid;
    const auto it = std::ranges::upper_bound(ranges, cp, {}, &compat::CodePointRange::first);
    return it != ranges.begin() && std::prev(it)->last >= cp;
  };
  std::string out;
  for (std::size_t i = 0; i < s.size();) {
    const auto b = static_cast<unsigned char>(s[i]);
    std::size_t n = b < 0x80 ? 1 : b >= 0xf0 ? 4 : b >= 0xe0 ? 3 : 2;
    n = std::min(n, s.size() - i);
    std::int32_t cp = b < 0x80 ? b : b & (0xff >> (n + 1));
    for (std::size_t k = 1; k < n; ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3f);
    if (invalid(cp)) {
      out.push_back('_');
    } else {
      out.append(s, i, n);
    }
    i += n;
  }
  return out;
}

/// The primary symbols' names at a program's external entry points, in address order.
std::vector<std::string> exported_names(const listing::ListingModel& model) {
  std::vector<std::string> out;
  for (const program::Address& a : model.entry_points()) {
    if (const program::Symbol* s = model.primary_symbol(a)) out.push_back(model.symbols().name(*s));
  }
  return out;
}
std::vector<std::string> exported_names(const program::Program& program) {
  std::vector<std::string> out;
  auto symbols = program::SymbolTable::load(program);
  auto references = program::ReferenceTable::load(program);
  if (!symbols || !references) return out;
  std::map<program::Address, const program::Symbol*> primary;
  for (const program::Symbol& s : symbols->all()) {
    if (symbols->primary(s)) primary.emplace(s.address, &s);
  }
  std::vector<program::Address> entries(references->entry_points().begin(), references->entry_points().end());
  std::ranges::sort(entries);
  for (const program::Address& a : entries) {
    if (const auto it = primary.find(a); it != primary.end()) out.push_back(symbols->name(*it->second));
  }
  return out;
}

/// MemoryBlockUtils.addExternalBlock: the EXTERNAL block grown by `length`, or made past the
/// rest; where the new room starts.
Result<std::string> add_external_block(ProgramView& program, std::int64_t length) {
  const auto item = [](std::string op, changeset::Value::Object fields) {
    changeset::Item i{std::move(op), std::move(fields)};
    i.source = changeset::Source::Imported;
    return i;
  };
  if (length <= 0) return fail(Errc::InvalidArgument, "Block must have a non-zero length");
  const std::vector<loaders::BlockInfo> blocks = program.blocks();
  for (const loaders::BlockInfo& b : blocks) {
    if (b.name != "EXTERNAL") continue;
    const std::string start = b.start.space + ":" + hex(b.start.offset + b.length);
    if (auto r = program.apply(item("block_uninitialized", {{"name", changeset::Value::text("EXTERNAL")}, {"address", changeset::Value::text(start)},
                                                           {"length", changeset::Value::integer(length)}, {"flags", changeset::Value::integer(b.flags)}}));
        !r || r->as_text() == nullptr) {
      return fail(Errc::InvalidArgument, "can't grow the EXTERNAL block");
    }
    if (auto r = program.apply(item("block_join_at", {{"address", changeset::Value::text(b.start.space + ":" + hex(b.start.offset))}, {"other", changeset::Value::text(start)}})); !r) {
      return std::unexpected(r.error());
    }
    return start;
  }
  // getNextAvailableAddress: past the highest block of the default space, on a 0x1000 boundary.
  const std::string space = program.listing().program().addresses().default_space()->name;
  std::optional<std::uint64_t> highest;
  for (const loaders::BlockInfo& b : blocks) {
    if (b.overlay || b.length == 0 || b.start.space != space) continue;
    highest = std::max(highest.value_or(0), b.start.offset + b.length - 1);
  }
  const std::uint64_t at = highest ? *highest + 0x1000 - (*highest % 0x1000) : 0x1000;
  const std::string start = space + ":" + hex(at);
  if (auto r = program.apply(item("block_uninitialized", {{"name", changeset::Value::text("EXTERNAL")},
                                                         {"address", changeset::Value::text(start)},
                                                         {"length", changeset::Value::integer(length)},
                                                         {"flags", changeset::Value::integer(4 | 2 | 16)},
                                                         {"comment", changeset::Value::text("NOTE: This block is artificial and is used to make relocations work correctly")}}));
      !r || r->as_text() == nullptr) {
    return fail(Errc::InvalidArgument, "can't make the EXTERNAL block");
  }
  return start;
}


/// MachoLoader.reexport, for one program: for each library it re-exports, found among what the
/// load made, else in the search folders, a thunk in the EXTERNAL block to each of its exports.
Result<void> reexport(ProgramView& program, const std::vector<std::string>& paths, const std::vector<LibraryLinker::Made>& made, const std::vector<std::string>& folders,
                      LibraryLinker& linker, const std::string& language, const NameCompare& compare, const compat::Profile& profile) {
  const auto item = [](std::string op, changeset::Value::Object fields) {
    changeset::Item i{std::move(op), std::move(fields)};
    i.source = changeset::Source::Imported;
    return i;
  };
  for (const std::string& path : paths) {
    std::optional<std::vector<std::string>> names;
    if (const auto match = std::ranges::find_if(made, [&](const LibraryLinker::Made& m) { return compare(m.name, path) == 0; }); match != made.end()) {
      names = exported_names(match->program->model());
    } else {
      for (const std::string& folder : folders) {
        const auto file = linker.find_in_project(path, folder, true, language, compare);
        if (!file) continue;
        if (const program::Program* lib = linker.opened(file->path)) names = exported_names(*lib);
        break;
      }
    }
    if (!names) continue;
    auto start = add_external_block(program, static_cast<std::int64_t>(names->size()) * 8);
    if (!start) return std::unexpected(start.error());
    const std::size_t colon = start->find(':');
    const std::string space = start->substr(0, colon);
    std::uint64_t at = std::stoull(start->substr(colon + 1), nullptr, 16);
    for (const std::string& raw : *names) {
      const std::string name = replace_invalid_chars(profile, raw);
      const std::string here = space + ":" + hex(at);
      if (auto r = program.apply(item("entry_point", {{"address", changeset::Value::text(here)}})); !r) return std::unexpected(r.error());
      if (auto r = program.apply(item("create_label", {{"address", changeset::Value::text(here)}, {"name", changeset::Value::text(name)}})); !r) return std::unexpected(r.error());
      if (auto r = program.apply(item("function_create", {{"entry", changeset::Value::text(here)}, {"last", changeset::Value::text(here)}, {"name", changeset::Value::text(name)}})); !r) {
        return std::unexpected(r.error());
      }
      auto location = program.apply(item("external_location", {{"library", changeset::Value::text(path)}, {"label", changeset::Value::text(name)}}));
      if (!location) return std::unexpected(location.error());
      if (location->as_text() == nullptr) return fail(Errc::Internal, "no external location for " + name);
      const std::string external = *location->as_text();
      if (auto r = program.apply(item("external_location_function", {{"address", changeset::Value::text(external)}})); !r) return std::unexpected(r.error());
      if (auto r = program.apply(item("function_thunk", {{"entry", changeset::Value::text(here)}, {"to", changeset::Value::text(external)}})); !r) return std::unexpected(r.error());
      at += 8;
    }
  }
  return {};
}

/// ProjectDataUtils.createDomainFolderPath: each element of the path a folder, the one there (a
/// folder link followed) or a new one, up to an element the project can't hold, which fails.
/// ProjectDataUtils.createDomainFolderPath: each folder of `path` made if missing, an internal
/// folder link followed; an external or broken one, or a folder beside a folder link of its name,
/// an I/O failure (the save then "Save failed for"). The real folder reached.
Result<std::string> create_folder_path(project::Project& project, const std::string& path) {
  std::string at = "/";
  std::vector<std::string> elements;
  for (std::size_t start = 0;;) {  // path.split("/")
    const std::size_t slash = path.find('/', start);
    elements.push_back(path.substr(start, slash == std::string::npos ? std::string::npos : slash - start));
    if (slash == std::string::npos) break;
    start = slash + 1;
  }
  // DomainFile.toString: the project's name, then the file's path.
  const auto named = [&](const std::string& p) { return project.locator().name + ":" + p; };
  for (const std::string& element : elements) {
    if (element.empty()) continue;
    const std::string next = project::join_path(at, element);
    auto folders = project.folders(at);
    const bool folder_there = folders && std::ranges::find(*folders, element) != folders->end();
    auto files = project.files(at);
    const auto file = files ? std::ranges::find_if(*files, [&](const project::FileEntry& f) { return f.name == element; }) : std::vector<project::FileEntry>::iterator{};
    if (files && file != files->end() && file->link && file->link->folder) {
      if (folder_there) return fail(Errc::Io, "Folder and folder-link name conflict encountered: " + named(next));
      if (file->link->external) return fail(Errc::Io, "May not follow external folder-link: " + named(next));
      const std::optional<std::string> linked = project.real_folder(next);
      if (!linked) return fail(Errc::Io, "May not follow broken folder-link: " + named(next));
      at = *linked;
      continue;
    }
    if (folder_there) {
      at = next;
      continue;
    }
    if (auto r = project.create_folder(at, element); !r) return std::unexpected(r.error());
    at = next;
  }
  return at;
}

/// Loaded.mirror's work at the save: the folders and links on the way, in order (a name already
/// there is left), then the program's executable path (its project path) and its file's FSRL.
Result<void> apply_mirror(project::Project& project, const Mirror& m, NewProgram& program) {
  for (const Mirror::Step& step : m.steps) {
    if (!step.target) {
      if (project.real_folder(step.folder)) continue;
      const auto [parent, name] = project::split_path(step.folder);
      if (auto r = project.create_folder(parent, name); !r) return r;
      continue;
    }
    const auto files = project.files(step.folder);
    if (files && std::ranges::any_of(*files, [&](const project::FileEntry& f) { return f.name == step.name; })) continue;
    if (auto r = project.create_link_file(step.folder, step.name, *step.target, step.relative, step.to_folder); !r) return std::unexpected(r.error());
  }
  for (const auto& [name, value] : {std::pair<std::string, std::string>{"Executable Location", append_path(m.folder, m.name)}, {"FSRL", m.fsrl}}) {
    auto set = program.apply(changeset::Item{"option_set", {{"list", changeset::Value::text("Program Information")}, {"name", changeset::Value::text(name)},
                                                            {"type", changeset::Value::text("string")}, {"value", changeset::Value::text(value)}}});
    if (!set) return std::unexpected(set.error());
  }
  return {};
}

// --- the save (LoadResults.save) --------------------------------------------------------------

/// Whether the project has a file of `name` in `folder`, its folder links followed: what
/// HeadlessAnalyzer.checkOverwrite and Loaded.save's createFile meet.
bool file_there(const project::Project& project, const std::string& folder, const std::string& name) {
  const std::optional<std::string> real = project.real_folder(folder);
  if (!real) return false;
  auto files = project.files(*real);
  return files && std::ranges::any_of(*files, [&](const project::FileEntry& f) { return f.name == name; });
}

/// HeadlessAnalyzer.checkOverwrite over every program a load made, before anything's saved:
/// a name the project has already refuses the whole load, is replaced at that program's
/// save (-overwrite: the programs returned), or is saved as Loaded.save's next free "name.0",
/// "name.1" … ("Keep both"), the load's links to it following. Two programs of one load going to
/// one place are Loaded.save's "name.N" whatever the choice, as its createFile retry names them.
/// Mirrored libraries aren't checked, as their full-path names never are.
Result<std::set<const NewProgram*>> check_conflicts(const project::Project& project, const ImportRequest& request, const std::vector<NewProgram*>& programs,
                                                    const std::set<const NewProgram*>& libraries, const std::set<const NewProgram*>& mirrored,
                                                    ImportResult& result) {
  std::set<const NewProgram*> replace;
  std::set<std::pair<std::string, std::string>> planned;  // the real folder (or the one asked for), the name
  std::vector<std::pair<std::string, std::string>> renamed;
  for (NewProgram* p : programs) {
    if (p->unsaveable() || mirrored.contains(p)) continue;
    const ImportRequest::OnConflict choice = libraries.contains(p) ? request.library_conflict() : request.conflict();
    const std::string where = project.real_folder(p->folder()).value_or(p->folder());
    const bool there = file_there(project, p->folder(), p->file_name());
    bool rename = planned.contains({where, p->file_name()});
    if (there && !rename) {
      if (choice == ImportRequest::OnConflict::Refuse) return fail(Errc::InvalidArgument, "Found conflicting program file in project: " + p->path());
      if (choice == ImportRequest::OnConflict::Replace) replace.insert(p);
      rename = choice == ImportRequest::OnConflict::KeepBoth;
    }
    if (rename) {
      const std::string asked = p->path();
      for (int i = 0;; ++i) {
        std::string name = p->file_name() + "." + std::to_string(i);
        if (file_there(project, p->folder(), name) || planned.contains({where, name})) continue;
        p->destination(p->folder(), std::move(name));
        break;
      }
      renamed.emplace_back(asked, p->path());
    }
    planned.insert({where, p->file_name()});
  }
  for (const auto& [from, to] : renamed) {
    for (NewProgram* p : programs) {
      if (auto r = p->relink(from, to); !r) return std::unexpected(r.error());
    }
  }
  result.renamed.insert(result.renamed.end(), renamed.begin(), renamed.end());
  return replace;
}

/// LoadResults.save: Loaded.save for each program in turn. `before` is a mirrored library's work
/// (its folders and links), true for one left unsaved ("Skipping save of existing file"). A
/// program's folders are made as createDomainFolderPath makes them, the file it replaces deleted,
/// its file made and its database written. An I/O failure there ("Save failed for") takes its file
/// away again (abortCreate), keeps the folders and goes on to the next, the import partial; a name
/// the project can't hold ends the save, what was saved staying.
Result<void> save_programs(project::Project& project, const std::vector<NewProgram*>& programs, const std::set<const NewProgram*>& replace,
                           const std::function<Result<bool>(NewProgram&)>& before, ImportResult& result) {
  for (NewProgram* p : programs) {
    auto skip = before(*p);
    if (!skip) return std::unexpected(skip.error());
    if (*skip) continue;
    if (const auto& why = p->unsaveable()) {
      // createDomainFolderPath makes the folders before the name it fails at; createFile isn't
      // reached.
      (void)create_folder_path(project, p->folder());
      return std::unexpected(*why);
    }
    auto saved = [&]() -> Result<std::string> {
      auto folder = create_folder_path(project, p->folder());
      if (!folder) return std::unexpected(folder.error());
      const std::string path = project::join_path(*folder, p->file_name());
      if (replace.contains(p) && file_there(project, *folder, p->file_name())) {
        if (auto r = project.delete_file(path); !r) return std::unexpected(r.error());
        result.replaced.push_back(path);
      }
      auto file = project.create_database_file(*folder, p->file_name(), "Program");
      if (!file) return std::unexpected(file.error());
      if (auto r = p->save(file->item.data_dir); !r) {
        (void)project.delete_file(file->path);
        return std::unexpected(r.error());
      }
      return file->path;
    }();
    if (!saved) {
      result.unsaved.emplace_back(p->path(), saved.error().message);
      continue;
    }
    result.programs.push_back({*saved, p->identity().language, p->identity().compiler_spec});
  }
  return {};
}

/// What a load saves: its programs in order (the primary first, when it's saved), its mirrored
/// libraries, and the files the conflict check replaces at their save.
struct LoadSave {
  std::vector<NewProgram*> programs;
  std::set<const NewProgram*> mirrored, replace;
};

/// HeadlessAnalyzer.checkOverwrite for a load (check_conflicts), after its fixups and before
/// "No memory blocks" and the save.
Result<LoadSave> check_load(const project::Project& project, const ImportRequest& request, const std::vector<LibraryLinker::Made>& saveable,
                            const std::vector<std::unique_ptr<Loaded>>& libraries, ImportResult& result) {
  LoadSave out;
  for (const LibraryLinker::Made& m : saveable) out.programs.push_back(m.program);
  std::set<const NewProgram*> libs;
  for (const auto& lib : libraries) {
    libs.insert(&lib->program());
    if (lib->mirror) out.mirrored.insert(&lib->program());
  }
  auto replace = check_conflicts(project, request, out.programs, libs, out.mirrored, result);
  if (!replace) return std::unexpected(replace.error());
  out.replace = std::move(*replace);
  return out;
}

/// LoadResults.save for a load: a mirrored library's folders and links first (Loaded.mirror), it
/// left unsaved when its file is there ("Skipping save of existing file").
Result<void> save_load(project::Project& project, const LoadSave& load, const std::vector<std::unique_ptr<Loaded>>& libraries, ImportResult& result) {
  const auto before = [&](NewProgram& p) -> Result<bool> {
    if (!load.mirrored.contains(&p)) return false;
    const auto lib = std::ranges::find_if(libraries, [&](const std::unique_ptr<Loaded>& l) { return &l->program() == &p; });
    if (auto r = apply_mirror(project, *(*lib)->mirror, p); !r) return std::unexpected(r.error());
    return (*lib)->existing || file_there(project, p.folder(), p.file_name());
  };
  return save_programs(project, load.programs, load.replace, before, result);
}

/// AbstractLibrarySupportLoader.loadLibraries: the libraries a program names, each found in the
/// destination or link search folder, else loaded from the first search path that has it in the
/// same language and compiler spec; what a loaded one names, queued a level deeper, to the depth
/// the options give.
class LibraryQueue {
 public:
  struct Context {
    project::Project& project;
    const lang::LanguageRegistry& languages;
    const compat::Profile& profile;
    const db::StoreOptions& store;
    const loaders::Environment& environment;
    const loaders::Loader& loader;
    const loaders::LoadSpec& spec;
    const loaders::Language& language;
    const std::vector<Option>& options;
    const ImportRequest& request;
    loaders::MessageLog& log;
    LibraryLinker& linker;
    ordinals::Lookup* ordinals = nullptr;  ///< with ordinal lookup
    int size = 0;                          ///< the language's
    loaders::LoadSession* session = nullptr;
  };

  explicit LibraryQueue(Context c) : c_(c) {
    compare_ = [this](std::string_view a, std::string_view b) { return c_.loader.compare_library_names(a, b); };
    load_libraries_ = loaders::option_bool(c_.options, loaders::kLoadLibrariesOption, false);
    link_existing_ = loaders::option_bool(c_.options, loaders::kLinkExistingOption, true);
    mirror_ = loaders::option_bool(c_.options, loaders::kMirrorLayoutOption, false);
  }

  [[nodiscard]] const NameCompare& compare() const { return compare_; }

  /// getLibraryDestinationFolderPath: the option's folder, else the import's.
  [[nodiscard]] std::string destination() const {
    const std::string chosen = loaders::option_string(c_.options, loaders::kLibraryDestinationOption, "");
    if (trim(chosen).empty()) return c_.request.folder;
    std::string unix = chosen;
    std::ranges::replace(unix, '\\', '/');
    return unix;
  }
  /// getLibraryDestinationSearchFolder: the destination, when libraries load and it's there.
  [[nodiscard]] std::optional<std::string> destination_search_folder() const {
    if (!load_libraries_) return std::nullopt;
    return existing(as_folder(destination()));
  }
  /// getLinkSearchFolder: the option's folder, else the import's, when it's there.
  [[nodiscard]] std::optional<std::string> link_search_folder() const {
    if (!search_all_ && !link_existing_) return std::nullopt;
    std::string chosen = loaders::option_string(c_.options, loaders::kLinkSearchFolderOption, "");
    if (trim(chosen).empty()) return existing(as_folder(c_.request.folder));
    std::ranges::replace(chosen, '\\', '/');
    return existing(as_folder(chosen));
  }
  /// postLoadProgramFixups' getLibrarySearchFolders.
  [[nodiscard]] std::vector<std::string> search_folders() const {
    std::vector<std::string> out;
    if (auto d = destination_search_folder()) out.push_back(*d);
    if (auto l = link_search_folder()) out.push_back(*l);
    return out;
  }
  [[nodiscard]] bool linking() const { return link_existing_ || load_libraries_; }
  /// getLibrarySearchPaths again, as the post-load fixups call it (re-exports, then linking):
  /// nothing kept, but what it logs logged again.
  void search_paths_again(const loaders::ByteProvider& provider) { (void)search_paths(provider); }

  /// getLibraryNames: a program's libraries in comparator order, less itself and UNKNOWN.
  [[nodiscard]] std::vector<std::string> library_names(const ProgramView& program, const std::string& provider_name) const {
    std::vector<std::string> names;
    for (const program::Symbol* lib : program.libraries()) names.push_back(lib->stored_name);
    std::ranges::stable_sort(names, [&](const std::string& a, const std::string& b) { return compare_(a, b) < 0; });
    std::erase_if(names, [&](const std::string& n) { return compare_(n, provider_name) == 0 || compare_(n, program.view_name()) == 0 || n == kUnknownLibrary; });
    return names;
  }

  /// loadLibraries for the primary program: the libraries loaded, in the order they came.
  /// Each run of the queue at one depth is decided in order, its loads built at once,
  /// then taken in order: what they name goes to the back of the queue, as it would one by one.
  Result<std::vector<std::unique_ptr<Loaded>>> run(const ProgramView& primary, const loaders::ByteProvider& provider) {
    std::vector<std::unique_ptr<Loaded>> loaded;
    std::vector<std::string> processed;  // a TreeSet by the comparator
    search_all_ = c_.loader.search_all_paths(c_.options, provider, c_.spec, c_.environment);
    const int depth = static_cast<int>(loaders::option_long(c_.options, loaders::kLibraryDepthOption, 1));
    std::deque<Unprocessed> queue;
    for (std::string& n : library_names(primary, provider.name())) queue.push_back({std::move(n), depth, false});
    const std::vector<SearchPath> paths = search_paths(provider);
    if (mirror_) {
      // findLibraryInProject looks where each search path is mirrored.
      std::vector<std::string> mirrored;
      for (const SearchPath& sp : paths) mirrored.push_back(sp.path);
      c_.linker.mirror(std::move(mirrored));
    }
    const std::optional<std::string> dest_search = destination_search_folder(), link_search = link_search_folder();
    const std::string dest = destination();
    while (!queue.empty()) {
      if (c_.request.canceled != nullptr && c_.request.canceled->load()) throw loaders::IoError("Operation cancelled");
      // Decide the run in order, each with its own log.
      std::vector<Step> steps;
      const int level = queue.front().depth;
      while (!queue.empty() && queue.front().depth == level) {
        Step step;
        step.item = std::move(queue.front());
        queue.pop_front();
        step.log = std::make_unique<loaders::MessageLog>();
        const std::string library(trim(step.item.name));
        if (step.item.depth == 0 || std::ranges::any_of(processed, [&](const std::string& p) { return compare_(p, library) == 0; })) continue;
        processed.push_back(library);
        if (c_.linker.find_in_project(library, dest_search, true, c_.spec.language, compare_)) {
          found(*step.log, library, *dest_search);
        } else if (c_.linker.find_in_project(library, link_search, true, c_.spec.language, compare_)) {
          found(*step.log, library, *link_search);
        } else if (load_libraries_ || search_all_) {
          step.library = library;
          if (auto chosen = choose(library, paths, *step.log); !chosen) {
            return std::unexpected(chosen.error());
          } else if (*chosen) {
            step.chosen = std::move(*chosen);
          } else {
            step.log->append("------------------------------------------------\n");
          }
        }
        steps.push_back(std::move(step));
      }
      // Build the chosen ones at once.
      std::vector<std::size_t> todo;
      for (std::size_t i = 0; i < steps.size(); ++i) {
        if (steps[i].chosen) todo.push_back(i);
      }
      std::atomic<std::size_t> next = 0;
      const auto work = [&]() {
        for (std::size_t k = next++; k < todo.size(); k = next++) {
          Step& step = steps[todo[k]];
          step.made = load(std::move(step.chosen->provider), step.chosen->spec, step.library, dest, std::move(step.log), step.chosen->fsrl);
        }
      };
      const std::size_t threads = std::min<std::size_t>(todo.size(), jobs());
      if (threads <= 1) {
        work();
      } else {
        std::vector<std::jthread> pool;
        for (std::size_t t = 0; t < threads; ++t) pool.emplace_back(work);
      }
      // Then take them in order.
      for (Step& step : steps) {
        if (!step.made) {
          if (step.log) {
            for (const std::string& line : step.log->lines()) c_.log.append(line);
          }
          continue;
        }
        if (!*step.made) return std::unexpected(step.made->error());
        std::unique_ptr<Loaded> made = std::move(**step.made);
        made->merge_into(c_.log);
        for (std::string& n : library_names(made->program(), made->provider->name())) queue.push_back({std::move(n), step.item.depth - 1, false});
        // processLibrary, by the library's name, a mirrored one's path.
        if (c_.ordinals != nullptr) process_ordinal_library(made->program(), made->name, *made->provider, made->fsrl, *c_.ordinals, c_.size, c_.log);
        if (c_.loader.performs_reexports(c_.options)) {
          for (std::string& path : c_.loader.reexported_libraries(*made->provider, made->spec, c_.environment)) {
            queue.push_back({std::move(path), step.item.depth, step.item.depth == 1});
          }
        }
        made->temporary = !load_libraries_ || step.item.temporary;
        c_.log.append(made->temporary ? "Library not saved to project." : "Saving library to: " + made->folder + made->name);  // Loaded.toString
        c_.log.append("------------------------------------------------\n");
        loaded.push_back(std::move(made));
      }
    }
    return loaded;
  }

  /// What run would do with each of the primary's libraries, deciding each as it does but loading
  /// none (Load Libraries' preview): linked already, found in the project's search folders
  /// (or there for another architecture), found on disk, or not found.
  Result<std::vector<LibraryLookup>> preview(const ProgramView& primary, const loaders::ByteProvider& provider) {
    std::vector<LibraryLookup> out;
    search_all_ = c_.loader.search_all_paths(c_.options, provider, c_.spec, c_.environment);
    const std::vector<SearchPath> paths = search_paths(provider);
    if (mirror_) {
      std::vector<std::string> mirrored;
      for (const SearchPath& sp : paths) mirrored.push_back(sp.path);
      c_.linker.mirror(std::move(mirrored));
    }
    const std::optional<std::string> dest_search = destination_search_folder(), link_search = link_search_folder();
    std::map<std::string, std::string> linked;
    for (const program::Symbol* lib : primary.libraries()) {
      if (lib->library_path && !lib->library_path->empty()) linked[lib->stored_name] = *lib->library_path;
    }
    for (const std::string& name : library_names(primary, provider.name())) {
      LibraryLookup row;
      row.name = name;
      const std::string library(trim(name));
      if (const auto it = linked.find(name); it != linked.end()) {
        row.state = LibraryLookup::State::Linked;
        row.where = it->second;
      } else if (const auto in_dest = c_.linker.find_in_project(library, dest_search, true, c_.spec.language, compare_)) {
        row.state = LibraryLookup::State::InProject;
        row.where = in_dest->path;
      } else if (const auto in_link = c_.linker.find_in_project(library, link_search, true, c_.spec.language, compare_)) {
        row.state = LibraryLookup::State::InProject;
        row.where = in_link->path;
      } else if (const auto other = c_.linker.find_in_project(library, link_search ? link_search : dest_search, false, c_.spec.language, compare_);
                 other && !c_.linker.same_architecture(*other, c_.spec.language)) {
        row.state = LibraryLookup::State::WrongArchitecture;
        row.where = other->path;
      } else if (load_libraries_ || search_all_) {
        loaders::MessageLog quiet;
        auto chosen = choose(library, paths, quiet);
        if (!chosen) return std::unexpected(chosen.error());
        if (*chosen) {
          row.state = LibraryLookup::State::OnDisk;
          row.where = (*chosen)->provider.location();
        }
      }
      out.push_back(std::move(row));
    }
    return out;
  }

 private:
  struct Unprocessed {
    std::string name;
    int depth = 0;
    bool temporary = false;
  };
  /// A file chosen for a library, and the spec it loads with.
  struct Chosen {
    loaders::ByteProvider provider;
    loaders::LoadSpec spec;
    std::string fsrl;  ///< candidateLibraryFsrl, as Java prints it
  };
  /// One library of a run: what was decided, and what loading it made.
  struct Step {
    Unprocessed item;
    std::string library;
    std::unique_ptr<loaders::MessageLog> log;
    std::optional<Chosen> chosen;
    std::optional<Result<std::unique_ptr<Loaded>>> made;
  };

  /// How many libraries load at once: the request's, else the host's threads, at most four.
  [[nodiscard]] std::size_t jobs() const {
    // A loader whose loads hand the next one something takes them in turn.
    if (c_.loader.uses_session()) return 1;
    if (c_.request.library_jobs > 0) return static_cast<std::size_t>(c_.request.library_jobs);
    return static_cast<std::size_t>(std::clamp(usable_cpus(), 1, 4));
  }

  std::optional<std::string> existing(std::string folder) const {
    if (!c_.project.files(folder)) return std::nullopt;
    return folder;
  }
  void found(loaders::MessageLog& log, const std::string& library, const std::string& folder) const {
    log.append("Found " + library + " in " + c_.project.locator().name + ":" + folder + "...");
    log.append("------------------------------------------------\n");
  }

  /// getLibrarySearchPaths: the import's list, else the project's, else the setting's, else
  /// Ghidra's defaults; none unless something will search them.
  std::vector<SearchPath> search_paths(const loaders::ByteProvider& provider) {
    if (!load_libraries_ && !search_all_ && !(mirror_ && link_existing_)) return {};
    std::vector<std::string> list;
    if (c_.request.library_search_paths) {
      list = *c_.request.library_search_paths;
    } else if (auto saved = project::saved_strings(c_.project.locator(), project::kLoaderOptionsState, project::kLibrarySearchPaths); saved && *saved) {
      list = **saved;
    } else {
      list = c_.request.default_search_paths.empty() ? ghidra_default_search_paths() : c_.request.default_search_paths;
    }
    return resolve_search_paths(list, provider, c_.log, [&](const loaders::ByteProvider& file) { return c_.loader.valid_search_path(file, c_.spec, c_.language); });
  }

  /// loadLibraryFromSearchPaths' choice: the first candidate of the same language and compiler
  /// spec, if any.
  Result<std::optional<Chosen>> choose(const std::string& library, const std::vector<SearchPath>& paths, loaders::MessageLog& log) {
    if (paths.empty()) return std::optional<Chosen>();
    log.append("Searching " + std::to_string(paths.size()) + " path" + (paths.size() > 1 ? "s" : "") + " for library " + library + "...");
    const std::vector<Candidate> candidates = find_on_disk(library, paths, compare_, c_.loader.versioned_frameworks(), log);
    if (candidates.empty()) {
      log.append("Library not found.");
      return std::optional<Chosen>();
    }
    for (const Candidate& candidate : candidates) {
      auto provider = candidate.open();
      if (!provider) return std::unexpected(provider.error());
      // matchSupportedLoadSpec: this loader's spec for the same language and compiler spec.
      try {
        for (const loaders::LoadSpec& s : c_.loader.find_load_specs(*provider, c_.environment)) {
          if (s.language == c_.spec.language && s.compiler_spec == c_.spec.compiler_spec) return std::optional<Chosen>(Chosen{std::move(*provider), s, candidate.shown()});
        }
      } catch (const loaders::IoError&) {
      }
      log.append("Skipping library which is the wrong architecture: " + candidate.shown());
    }
    return std::optional<Chosen>();
  }

  /// doLoad for a library: its program in the destination, below it the folder an absolute name
  /// gives, named for the library as the program asked for it.
  Result<std::unique_ptr<Loaded>> load(loaders::ByteProvider provider, const loaders::LoadSpec& spec, const std::string& library, const std::string& dest,
                                       std::unique_ptr<loaders::MessageLog> log, std::string fsrl) {
    auto made = std::make_unique<Loaded>();
    made->fsrl = std::move(fsrl);
    made->log = std::move(log);
    made->spec = spec;
    made->provider = std::make_unique<loaders::ByteProvider>(std::move(provider));
    made->request = std::make_unique<ImportRequest>(c_.request);
    made->name = library;
    made->folder = with_slash(dest);
    made->request->folder = as_folder(append_path(made->folder, java_full_path(library).value_or("")));
    std::string file_name(loaders::file_name_of(library));
    if (mirror_) {
      // Named for where it was found, and saved where that leads on disk (Loaded.mirror).
      const std::string& location = made->provider->location();
      made->name = mirrored_project_path(location);
      auto walked = mirror_walk(made->folder, location);
      if (!walked) return std::unexpected(walked.error());
      made->mirror = std::move(*walked);
      made->request->folder = made->mirror->folder;
      file_name = made->mirror->name;
      // A file already where it would go keeps its place: Loaded.mirror's DuplicateFileException
      // ("Skipping save of existing file"), the load kept in memory for the linking.
      if (const auto real = c_.project.real_folder(made->mirror->folder)) {
        const auto files = c_.project.files(*real);
        made->existing = files && std::ranges::any_of(*files, [&](const project::FileEntry& f) { return f.name == file_name; });
      }
    }
    if (made->existing) {
      made->factory = std::make_unique<Factory>(std::filesystem::temp_directory_path() / "geryon-mirrored", *made->request, c_.languages, c_.profile, c_.store,
                                                c_.loader.name(), *made->log, *made->provider);
    } else {
      made->factory = std::make_unique<Factory>(c_.project, *made->request, c_.languages, c_.profile, c_.store, c_.loader.name(), *made->log, *made->provider);
    }
    made->factory->share(&project_lock_);
    made->factory->name_is_file();
    made->log->append("Loading " + made->provider->qualified_fsrl() + "...");
    const loaders::LoadRequest load{*made->provider, spec, c_.options, c_.language, c_.environment, *made->log, file_name, nullptr,
                                    c_.request.canceled, c_.session};
    Result<void> loaded = fail(Errc::Internal, "not loaded");
    try {
      loaded = c_.loader.load(load, *made->factory);
    } catch (const loaders::IoError& e) {
      return fail(Errc::Parse, made->provider->name() + ": " + e.what());
    }
    if (!loaded) return std::unexpected(loaded.error());
    if (made->factory->made().empty()) return fail(Errc::Internal, "the loader made no program of " + made->provider->name());
    return made;
  }

  Context c_;
  NameCompare compare_;
  bool load_libraries_ = false, search_all_ = false, link_existing_ = true, mirror_ = false;
  std::mutex project_lock_;
};

}  // namespace

namespace {

/// ProgramLoader.getLoaderOptions: each -loader- argument sets the option that takes it; then
/// each option the request names, whose name must be one of the loader's.
Result<void> apply_arguments(std::vector<Option>& options, const ImportRequest& request, const loaders::Language* language, std::vector<std::string>& log) {
  for (const auto& [arg, value] : request.loader_args) {
    const auto found = std::ranges::find_if(options, [&](const Option& o) { return !o.argument.empty() && to_lower(o.argument) == to_lower(arg); });
    if (found == options.end()) {
      log.push_back("Skipping unsupported " + arg + " argument");
      continue;
    }
    if (!found->parse(value, language)) {
      return fail(Errc::InvalidArgument, "Failed to apply \"" + arg + "\" to \"" + found->name + "\" (bad: \"" + value + "\")");
    }
  }
  for (const auto& [name, value] : request.named_options) {
    const auto found = std::ranges::find_if(options, [&](const Option& o) { return o.name == name; });
    if (found == options.end()) return fail(Errc::InvalidArgument, "The loader has no option \"" + name + "\"");
    if (!found->parse(value, language)) return fail(Errc::InvalidArgument, "Failed to apply \"" + value + "\" to \"" + name + "\"");
  }
  return {};
}

/// A file a load reads besides its own, from disk as new RandomAccessFile(f, "r") opens it: what
/// FileNotFoundException says if it can't.
Result<loaders::ByteProvider> open_from_disk(const std::string& path) {
  std::error_code ec;
  if (std::filesystem::is_directory(path, ec)) return fail(Errc::Io, path + " (Is a directory)");
  if (!std::filesystem::exists(path, ec)) return fail(Errc::Io, path + " (No such file or directory)");
  auto opened = loaders::ByteProvider::open(path);
  if (!opened) return fail(Errc::Io, path + " (Permission denied)");
  return opened;
}

}  // namespace

Result<ImportResult> Importer::import_into(edit::Editor& editor, const program::Program& program, listing::ListingModel& model, const ImportRequest& request,
                                           db::Changes* changed, std::string* log_text) const {
  auto provider = loaders::ByteProvider::open(request.file);
  if (!provider) return std::unexpected(provider.error());
  return import_into(editor, program, model, request, *provider, changed, log_text);
}

Result<ImportResult> Importer::load_into(edit::Editor& editor, const program::Program& program, listing::ListingModel& model, const ImportRequest& request,
                                         const loaders::ByteProvider& bytes, db::Changes* changed, std::string* log_text,
                                         const loaders::Language* open) const {
  const loaders::ByteProvider* provider = &bytes;
  std::optional<loaders::LoadSpec> chosen = request.spec;
  if (!chosen) {
    // AddToProgramDialog: the loader asked for, else the first, each with its one spec.
    const loaders::Loader* wanted = request.loader.empty() ? nullptr : named_loader(request.loader, profile_);
    if (!request.loader.empty() && wanted == nullptr) return fail(Errc::NotFound, "no native loader " + request.loader);
    for (const loaders::SupportedSpecs& s : plan_into(*provider, program).supported) {
      if (!s.specs.empty() && (wanted == nullptr || s.loader == wanted)) {
        chosen = s.specs.front();
        break;
      }
    }
    if (!chosen) return fail(Errc::Unsupported, "No load spec found for import file: " + provider->name());
  }
  const loaders::LoadSpec& spec = *chosen;
  const loaders::Loader* loader = loaders::find_loader(spec.loader);
  if (loader == nullptr) return fail(Errc::NotFound, "no loader " + spec.loader);
  if (!loader->supports_load_into()) return fail(Errc::Unsupported, spec.loader + " can't add to a program");
  // AbstractProgramLoader.loadInto.
  if (!spec.complete()) return fail(Errc::InvalidArgument, "Load spec is incomplete");
  const lang::LanguageDescription* description = languages_.find(spec.language);
  if (description == nullptr) return fail(Errc::NotFound, "no language " + spec.language);
  std::unique_ptr<loaders::Language> opened;
  if (open == nullptr || open->id() != spec.language || open->compiler_spec_id() != spec.compiler_spec) {
    auto language = loaders::Language::open(*description, spec.compiler_spec);
    if (!language) return std::unexpected(language.error());
    opened = std::move(*language);
    open = opened.get();
  }
  const loaders::Language& language = *open;
  const loaders::ExistingProgram existing = existing_program(program);
  const loaders::Environment env = environment();

  ImportResult result;
  result.loader = std::string(loader->name());
  result.spec = spec;
  result.options = request.options ? *request.options : loader->default_options(*provider, spec, &language, &existing);
  if (!request.options) {
    if (auto r = apply_arguments(result.options, request, &language, result.log); !r) return std::unexpected(r.error());
  }
  // AddToProgramDialog.validateFormInput: what the loader says is wrong stops it.
  if (auto wrong = loader->validate_options(*provider, spec, result.options, language, &existing)) return fail(Errc::InvalidArgument, *wrong);
  loaders::MessageLog log;
  struct LogText {
    const loaders::MessageLog& log;
    std::string* out;
    ~LogText() {
      if (out != nullptr) *out = log.text();
    }
  } keep_log{log, log_text};
  loaders::LoadRequest load{*provider, spec, result.options, language, env, log, provider->name(), &existing, request.canceled, nullptr};
  load.settings = &request.loader_settings;
  // A file the loader reads besides its own: DbgLoader's parent PE, from disk as Java opens it,
  // or with import.dbg_parent's "disk_then_program", the bytes the program's import kept.
  load.open_related = [&](const std::string& path) -> Result<loaders::ByteProvider> {
    auto opened = open_from_disk(path);
    if (opened) return opened;
    const auto it = request.loader_settings.find("import.dbg_parent");
    if (it != request.loader_settings.end() && it->second == "disk_then_program" && !program.file_bytes().empty()) {
      const program::FileBytes& fb = program.file_bytes().front();
      std::vector<std::byte> bytes(static_cast<std::size_t>(fb.size));
      if (auto r = program.read_file_bytes(fb, 0, bytes, false); !r) return std::unexpected(r.error());
      return loaders::ByteProvider::from_bytes(std::move(bytes), fb.name, path);
    }
    return opened;
  };
  db::Changes made;
  const std::uint64_t commits = editor.commits();
  // The load is rolled back by undoing it: there must be a step of undo to hold it, even where
  // db.max_undos keeps none. What's kept is as it was once the load's done.
  const int undos = editor.max_undos();
  if (undos < 1) editor.set_max_undos(1);
  struct Undos {
    edit::Editor& editor;
    int count;
    ~Undos() {
      if (editor.max_undos() != count) editor.set_max_undos(count);
    }
  } keep_undos{editor, undos};
  OpenProgram sink(editor, program, model, loader->name(), log, &made);
  Result<void> loaded = fail(Errc::Internal, "not loaded");
  // AbstractLibrarySupportLoader.loadProgramInto: the spec's language must be the program's, and
  // the load is logged before and after.
  const bool library_support = loader->supports_libraries();
  if (library_support && (spec.language != program.language_id() || spec.compiler_spec != program.compiler_spec_id())) {
    const std::string message = provider->location() + " does not have the same language/compiler spec as program " + program.name();
    log.append(message);
    return fail(Errc::InvalidArgument, message);
  }
  if (library_support) log.append("Loading " + provider->location() + "...");
  try {
    loaded = loader->load_into(load, sink);
  } catch (const loaders::IoError& e) {
    loaded = fail(Errc::Parse, e.what());
  }
  if (loaded && library_support) log.append("--------------------------------------------------------------------\n");
  if (!loaded) {
    // The transaction ends unsuccessfully: nothing the load did stays, and there's nothing to
    // redo. (The redo history from before it went with its first item, where Ghidra keeps it,
    // and at the undo limit the oldest step did too.)
    if (editor.commits() != commits) {
      auto undone = editor.undo();
      if (!undone) return fail(undone.error().code, loaded.error().message + "; undoing it failed: " + undone.error().message);
      if (!*undone) return fail(Errc::Internal, loaded.error().message + "; there was nothing to undo it with");
      model.apply(editor.changes());
      editor.discard_undone();
    }
    return std::unexpected(loaded.error());
  }
  for (const std::string& line : log.lines()) result.log.push_back(line);
  result.log_text = log.text();
  if (changed != nullptr) *changed = std::move(made);
  return result;
}

Result<ImportResult> Importer::trial_load(const loaders::ByteProvider& provider, const loaders::LoadSpec& spec, const loaders::Language& language,
                                          const std::filesystem::path& scratch) const {
  const loaders::Loader* loader = loaders::find_loader(spec.loader);
  if (loader == nullptr) return fail(Errc::NotFound, "no loader " + spec.loader);
  if (!spec.complete()) return fail(Errc::InvalidArgument, "Load spec is incomplete");
  const loaders::Environment env = environment();
  ImportResult result;
  result.loader = std::string(loader->name());
  result.spec = spec;
  result.options = loader->default_options(provider, spec, &language, nullptr);
  loaders::MessageLog log;
  loaders::LoadSession session;
  const loaders::LoadRequest load{provider, spec, result.options, language, env, log, provider.name(), nullptr, nullptr, &session};
  ImportRequest request;
  Factory factory(scratch, request, languages_, profile_, store_, loader->name(), log, provider);
  Result<void> loaded = fail(Errc::Internal, "not loaded");
  try {
    loaded = loader->load(load, factory);
  } catch (const loaders::IoError& e) {
    return fail(Errc::Parse, provider.name() + ": " + e.what());
  }
  if (!loaded) return std::unexpected(loaded.error());
  for (const auto& m : factory.made()) {
    if (auto r = m->post_load(result.options); !r) return std::unexpected(r.error());
  }
  for (const std::string& line : log.lines()) result.log.push_back(line);
  result.log_text = log.text();
  return result;
}

struct Importer::TrialBase {
  std::unique_ptr<NewProgram> program;
  const loaders::Language* language = nullptr;
};

Result<std::shared_ptr<Importer::TrialBase>> Importer::trial_base(const loaders::ByteProvider& provider, const loaders::LoadSpec& spec,
                                                                 const loaders::Language& language, const std::filesystem::path& scratch) const {
  const loaders::Loader* loader = loaders::find_loader(spec.loader);
  if (loader == nullptr) return fail(Errc::NotFound, "no loader " + spec.loader);
  const std::vector<Option> options = loader->default_options(provider, spec, &language, nullptr);
  loaders::MessageLog log;
  loaders::LoadSession session;
  const loaders::LoadRequest load{provider, spec, options, language, environment(), log, provider.name(), nullptr, nullptr, &session};
  ImportRequest request;
  Factory factory(scratch, request, languages_, profile_, store_, loader->name(), log, provider);
  Result<void> loaded = fail(Errc::Internal, "not loaded");
  try {
    loaded = loader->load(load, factory);
  } catch (const loaders::IoError& e) {
    return fail(Errc::Parse, provider.name() + ": " + e.what());
  }
  if (!loaded) return std::unexpected(loaded.error());
  if (factory.made().empty()) return fail(Errc::Internal, "the load made no program");
  if (auto r = factory.made().front()->post_load(options); !r) return std::unexpected(r.error());
  auto base = std::make_shared<TrialBase>();
  base->program = std::move(factory.made().front());
  base->language = &language;
  factory.made().clear();
  return base;
}

struct Importer::LoadedLike {
  std::unique_ptr<loaders::Language> language;
  std::shared_ptr<TrialBase> base;
};

namespace {

/// ImporterUtilities.getProvider and getLoadSpec: the program's first file bytes as they were,
/// and the loader its format names with the spec in its language and compiler spec.
struct ProgramSource {
  std::optional<loaders::ByteProvider> provider;
  const loaders::Loader* loader = nullptr;
  std::optional<loaders::LoadSpec> spec;
};

Result<ProgramSource> source_of(const program::Program& like, const loaders::Environment& environment) {
  ProgramSource out;
  if (like.file_bytes().empty()) return out;
  const program::FileBytes& fb = like.file_bytes().front();
  std::vector<std::byte> original(static_cast<std::size_t>(fb.size));
  if (auto r = like.read_file_bytes(fb, 0, original, false); !r) return std::unexpected(r.error());
  out.provider = loaders::ByteProvider::from_bytes(std::move(original), fb.name);
  const std::string format = like.option("Program Information", "Executable Format").value_or("");
  for (const loaders::SupportedSpecs& s : loaders::supported_load_specs(*out.provider, environment)) {
    const std::string_view name = s.loader != nullptr ? s.loader->name() : std::string_view();
    const auto lower = [](unsigned char c) { return std::tolower(c); };
    if (!std::ranges::equal(name, format, {}, lower, lower)) continue;
    for (const loaders::LoadSpec& candidate : s.specs) {
      if (candidate.language == like.language_id() && candidate.compiler_spec == like.compiler_spec_id()) {
        out.spec = candidate;
        out.loader = s.loader;
        break;
      }
    }
    break;  // LoaderMap.firstKey()
  }
  return out;
}

}  // namespace

Result<std::shared_ptr<Importer::LoadedLike>> Importer::load_like(const program::Program& like, const std::filesystem::path& file,
                                                                  const std::filesystem::path& scratch) const {
  // getProvider and getLoadSpec.
  if (like.file_bytes().empty()) return fail(Errc::NotFound, "the program keeps no file bytes");
  auto source = source_of(like, environment());
  if (!source) return std::unexpected(source.error());
  const std::optional<loaders::LoadSpec>& spec = source->spec;
  if (!spec) return fail(Errc::NotFound, "no load spec for " + like.name());
  auto provider = loaders::ByteProvider::open(file);
  if (!provider) return std::unexpected(provider.error());
  const lang::LanguageDescription* description = languages_.find(spec->language);
  if (description == nullptr) return fail(Errc::NotFound, "no language " + spec->language);
  auto language = loaders::Language::open(*description, spec->compiler_spec);
  if (!language) return std::unexpected(language.error());
  auto out = std::make_shared<LoadedLike>();
  out->language = std::move(*language);
  // new ElfLoader().load with the spec: the ELF loader's default options, as the original
  // loader's are where it's the ELF loader (another format's file ElfLoader can't load anyway).
  loaders::LoadSpec elf = *spec;
  elf.loader = "Executable and Linking Format (ELF)";
  auto base = trial_base(*provider, elf, *out->language, scratch);
  if (!base) return std::unexpected(base.error());
  out->base = std::move(*base);
  return out;
}

listing::ListingModel& Importer::model_of(LoadedLike& loaded) { return loaded.base->program->model(); }

std::string_view library_state_name(LibraryLookup::State state) {
  switch (state) {
    case LibraryLookup::State::Linked: return "linked";
    case LibraryLookup::State::InProject: return "in project";
    case LibraryLookup::State::OnDisk: return "on disk";
    case LibraryLookup::State::WrongArchitecture: return "wrong architecture";
    case LibraryLookup::State::Missing: return "missing";
  }
  return "missing";
}

Result<LibraryPlan> Importer::library_plan(const program::Program& program) const {
  if (program.file_bytes().empty()) return fail(Errc::Unsupported, "Cannot Load Libraries. Program does not have file bytes associated with it.");
  auto source = source_of(program, environment());
  if (!source) return std::unexpected(source.error());
  const auto unsupported = [] { return fail(Errc::Unsupported, "Cannot Load Libraries. Program does not support library loading."); };
  if (!source->spec || source->loader == nullptr) return unsupported();
  const lang::LanguageDescription* description = languages_.find(source->spec->language);
  if (description == nullptr) return fail(Errc::NotFound, "Language not found.");
  auto language = loaders::Language::open(*description, source->spec->compiler_spec);
  if (!language) return std::unexpected(language.error());
  const std::vector<Option> defaults = source->loader->default_options(*source->provider, *source->spec, language->get(), nullptr);
  if (std::ranges::none_of(defaults, [](const Option& o) { return o.name == loaders::kLoadOnlyLibrariesOption; })) return unsupported();
  LibraryPlan plan;
  plan.loader = std::string(source->loader->name());
  plan.spec = *source->spec;
  // LoadLibrariesOptionsDialog.getLoadLibraryOptions, in the loader's order; the depth too.
  for (Option o : defaults) {
    if (o.name == loaders::kLoadOnlyLibrariesOption || o.name == loaders::kLoadLibrariesOption) {
      o.value = true;
      plan.options.push_back(std::move(o));
    } else if (o.name == loaders::kLinkExistingOption || o.name == loaders::kLinkSearchFolderOption || o.name == loaders::kLibrarySearchPathsOption ||
               o.name == loaders::kLibraryDestinationOption || o.name == loaders::kMirrorLayoutOption || o.name == loaders::kLibraryDepthOption) {
      plan.options.push_back(std::move(o));
    }
  }
  return plan;
}

namespace {

/// The libraries' options as the dialog leaves them: Only Load Libraries and Load Libraries From
/// Disk on whatever was asked.
std::vector<loaders::Option> forced_library_options(std::vector<loaders::Option> options) {
  for (loaders::Option& o : options) {
    if (o.name == loaders::kLoadOnlyLibrariesOption || o.name == loaders::kLoadLibrariesOption) o.value = true;
  }
  return options;
}

}  // namespace

Result<std::vector<LibraryLookup>> Importer::library_preview(project::Project& project, const program::Program& program, listing::ListingModel& model,
                                                             const std::string& path, const ImportRequest& given) const {
  auto plan = library_plan(program);
  if (!plan) return std::unexpected(plan.error());
  auto source = source_of(program, environment());
  if (!source) return std::unexpected(source.error());
  const lang::LanguageDescription* description = languages_.find(source->spec->language);
  if (description == nullptr) return fail(Errc::NotFound, "Language not found.");
  auto language = loaders::Language::open(*description, source->spec->compiler_spec);
  if (!language) return std::unexpected(language.error());
  ImportRequest request = given;
  request.folder = parent_folder(path);
  std::vector<Option> options = given.options ? *given.options : plan->options;
  if (!given.options) {
    std::vector<std::string> skipped;
    if (auto r = apply_arguments(options, given, language->get(), skipped); !r) return std::unexpected(r.error());
  }
  options = forced_library_options(std::move(options));
  const loaders::Environment env = environment();
  loaders::MessageLog log;
  LibraryLinker linker(project, languages_, profile_, log);
  linker.versioned(source->loader->versioned_frameworks());
  // The open program's view, for its libraries: nothing is applied through it.
  struct ReadOnlyView final : ProgramView {
    ReadOnlyView(const program::Program& p, const listing::ListingModel& m) : p_(p), m_(m) {}
    Result<changeset::Value> apply(changeset::Item) override { return fail(Errc::Unsupported, "a preview applies nothing"); }
    void attach(std::string, loaders::Attachment) override {}
    std::string view_name() const override { return p_.name(); }
    const program::Program& view_program() const override { return p_; }
    const listing::ListingModel& view_model() const override { return m_; }
    const program::Program& p_;
    const listing::ListingModel& m_;
  } primary(program, model);
  LibraryQueue queue(LibraryQueue::Context{project, languages_, profile_, store_, env, *source->loader, *source->spec, **language, options, request, log, linker,
                                           nullptr, description->size, nullptr});
  try {
    return queue.preview(primary, *source->provider);
  } catch (const loaders::IoError& e) {
    return fail(Errc::Io, e.what());
  }
}

Result<ImportResult> Importer::load_libraries(project::Project& project, edit::Editor& editor, const program::Program& program, listing::ListingModel& model,
                                              const std::string& path, const ImportRequest& given, db::Changes* changed, std::string* log_text) const {
  auto plan = library_plan(program);
  if (!plan) return std::unexpected(plan.error());
  auto source = source_of(program, environment());
  if (!source) return std::unexpected(source.error());
  const loaders::Loader* loader = source->loader;
  const loaders::LoadSpec& spec = *source->spec;
  const loaders::ByteProvider& provider = *source->provider;
  const lang::LanguageDescription* description = languages_.find(spec.language);
  if (description == nullptr) return fail(Errc::NotFound, "Language not found.");
  auto language = loaders::Language::open(*description, spec.compiler_spec);
  if (!language) return std::unexpected(language.error());
  // ImporterSettings: the program's own name and folder.
  ImportRequest request = given;
  request.folder = parent_folder(path);
  request.name = program.name();
  ImportResult result;
  result.spec = spec;
  result.options = given.options ? *given.options : plan->options;
  if (!given.options) {
    if (auto r = apply_arguments(result.options, given, language->get(), result.log); !r) return std::unexpected(r.error());
  }
  result.options = forced_library_options(std::move(result.options));
  const loaders::Environment env = environment();
  loaders::MessageLog log;
  loaders::LoadSession session;
  LibraryLinker linker(project, languages_, profile_, log);
  linker.versioned(loader->versioned_frameworks());
  std::optional<ordinals::Lookup> lookup;
  if (loader->ordinal_lookup(result.options)) {
    lookup.emplace(ordinals::Dirs{request.symbols.shipped, request.symbols.ghidra_user, request.symbols.own, request.symbols.write_ghidra});
  }
  // What the open program gets is one step of undo.
  editor.group_steps("Load Libraries");
  struct Ungroup {
    edit::Editor& e;
    ~Ungroup() { e.group_steps(std::nullopt); }
  } ungroup{editor};
  OpenProgram primary(editor, program, model, loader->name(), log, changed);
  // loadProgram with Only Load Libraries: the open program (LoadedOpen), then its libraries.
  LibraryQueue queue(LibraryQueue::Context{project, languages_, profile_, store_, env, *loader, spec, **language, result.options, request, log, linker,
                                           lookup ? &*lookup : nullptr, description->size, &session});
  std::vector<std::unique_ptr<Loaded>> libraries;
  try {
    auto found = queue.run(primary, provider);
    if (!found) return std::unexpected(found.error());
    libraries = std::move(*found);
  } catch (const loaders::IoError& e) {
    return fail(Errc::Io, e.what());
  }
  struct LookupCleanup {
    bool ordinal_support;
    ~LookupCleanup() {
      if (ordinal_support) ordinals::Lookup::cleanup();
    }
  } cleanup{loader->supports_ordinals()};
  std::vector<LibraryLinker::Made> made, saveable;
  for (const auto& lib : libraries) {
    made.push_back({lib->name, lib->folder, &lib->program()});
    if (!lib->temporary) saveable.push_back(made.back());
    if (lib->temporary) linker.ignore(lib->program().path());
  }
  const auto merge = [&]() {
    for (const auto& lib : libraries) lib->merge_into(log);
  };
  // The open program's steps go to its model as they're made.
  const auto follow = [&]() {
    model.apply(editor.changes());
    if (changed != nullptr) changed->merge(editor.changes());
  };
  // AbstractProgramLoader.load: every program it has gets the processor's labels and its source
  // languages, the open one first.
  {
    Building building(editor, program);
    if (auto r = building.processor_labels(result.options); !r) return std::unexpected(r.error());
    follow();
    if (auto r = building.source_languages(); !r) return std::unexpected(r.error());
    follow();
  }
  for (const LibraryLinker::Made& m : made) {
    if (auto r = m.program->post_load(result.options); !r) return std::unexpected(r.error());
    merge();
  }
  // postLoadProgramFixups, over the open program and the libraries.
  if (loader->performs_reexports(result.options)) {
    const std::vector<std::string> folders = queue.search_folders();
    queue.search_paths_again(provider);
    if (auto r = reexport(primary, loader->reexported_libraries(provider, spec, env), made, folders, linker, spec.language, queue.compare(), profile_); !r) {
      log.append(r.error().message);
    }
    for (std::size_t i = 0; i < made.size(); ++i) {
      const auto paths = loader->reexported_libraries(*libraries[i]->provider, libraries[i]->spec, env);
      if (auto r = reexport(*made[i].program, paths, made, folders, linker, spec.language, queue.compare(), profile_); !r) log.append(r.error().message);
      merge();
    }
  }
  if (lookup) {
    if (auto r = apply_ordinals(primary, *lookup, description->size, log); !r) return std::unexpected(r.error());
    for (const LibraryLinker::Made& m : saveable) {
      if (auto r = apply_ordinals(*m.program, *lookup, description->size, log); !r) return std::unexpected(r.error());
      merge();
    }
  }
  if (queue.linking()) {
    const std::vector<std::string> folders = queue.search_folders();
    queue.search_paths_again(provider);
    if (auto r = linker.link(primary, saveable, folders, spec.language, queue.compare()); !r) return std::unexpected(r.error());
    for (const LibraryLinker::Made& m : saveable) {
      if (auto r = linker.link(*m.program, saveable, folders, spec.language, queue.compare()); !r) return std::unexpected(r.error());
    }
  }
  if (loader->resolves_external_symbols()) {
    linker.use_made(made);
    if (auto r = linker.resolve(primary, with_slash(request.folder) + program.name()); !r) return std::unexpected(r.error());
    for (const LibraryLinker::Made& m : made) {
      if (auto r = linker.resolve(*m.program, m.folder + m.name); !r) return std::unexpected(r.error());
    }
  }
  if (request.canceled != nullptr && request.canceled->load()) return fail(Errc::Io, std::string(kCanceled));
  if (loader->supports_ordinals()) ordinals::Lookup::cleanup();
  const auto unsaved = [&](const Error& e) -> Result<ImportResult> {
    merge();
    if (log_text != nullptr) *log_text = log.text();
    return std::unexpected(e);
  };
  // LoadResults.save: the libraries, after the conflict check; the open program
  // (LoadedOpen) is the user's to save.
  auto to_save = check_load(project, request, saveable, libraries, result);
  if (!to_save) return unsaved(to_save.error());
  if (auto r = save_load(project, *to_save, libraries, result); !r) return unsaved(r.error());
  merge();
  for (const std::string& line : log.lines()) result.log.push_back(line);
  result.log_text = log.text();
  if (log_text != nullptr) *log_text = result.log_text;
  return result;
}


Result<ImportResult> Importer::trial_load_into(TrialBase& base, const loaders::ByteProvider& provider, std::string_view loader) const {
  NewProgram& p = *base.program;
  ImportRequest request;
  request.loader = std::string(loader);
  // An in-memory base has no file on disk: a .dbg's parent is the bytes its load kept.
  request.loader_settings["import.dbg_parent"] = "disk_then_program";
  const std::uint64_t commits = p.editor().commits();
  auto result = load_into(p.editor(), p.program(), p.model(), request, provider, nullptr, nullptr, base.language);
  if (p.editor().commits() != commits) {
    // What it did goes, as an undo takes it.
    if (auto undone = p.editor().undo(); !undone) return fail(undone.error().code, "undoing the load failed: " + undone.error().message);
    p.model().apply(p.editor().changes());
    p.editor().discard_undone();
  }
  return result;
}

Result<void> Importer::trial_edit(TrialBase& base, const std::function<Result<void>(edit::Editor&, listing::ListingModel&)>& edit, bool keep) const {
  NewProgram& p = *base.program;
  const std::uint64_t commits = p.editor().commits();
  auto done = p.editor().step("Trial Edit", [&] { return edit(p.editor(), p.model()); });
  if (p.editor().commits() == commits) return done;
  p.model().apply(p.editor().changes());
  if (keep) return done;
  if (auto undone = p.editor().undo(); !undone) return fail(undone.error().code, "undoing the edit failed: " + undone.error().message);
  p.model().apply(p.editor().changes());
  p.editor().discard_undone();
  return done;
}

std::pair<edit::Editor*, listing::ListingModel*> Importer::trial_program(TrialBase& base) { return {&base.program->editor(), &base.program->model()}; }

bool Importer::knows_loader(std::string_view name) const {
  return named_loader(name, profile_) != nullptr || std::ranges::any_of(profile_.loaders, [&](const compat::NameEntry& e) { return e.value == name; });
}

Result<loaders::ByteProvider> open_source(const std::filesystem::path& file) {
  const std::string text = file.string();
  if (!text.starts_with("file://")) return loaders::ByteProvider::open(file);
  auto located = loaders::locate_fsrl(text);
  if (!located) return std::unexpected(located.error());
  if (!located->file) return fail(Errc::InvalidArgument, text + " is a folder");
  return std::move(*located->file);
}

Result<ImportResult> Importer::import(project::Project& project, const ImportRequest& request, std::string* log_text) const {
  // The bytes keep the file's name (FileBytes, block sources); the import's name is the program's.
  auto provider = open_source(request.file);
  if (!provider) return std::unexpected(provider.error());
  return import(project, request, *provider, log_text);
}

Result<ImportResult> Importer::import(project::Project& project, const ImportRequest& request, const loaders::ByteProvider& bytes,
                                      std::string* log_text) const {
  // A RuntimeException out of a search path's file system isn't caught as an IOException
  // is: the import fails with it.
  try {
    return import_bytes(project, request, bytes, log_text);
  } catch (const loaders::ContainerFailure& e) {
    return fail(Errc::Parse, e.what());
  } catch (const ordinals::NumberFormatError& e) {
    return fail(Errc::Parse, e.what());
  }
}

Result<ImportResult> Importer::import_bytes(project::Project& project, const ImportRequest& request, const loaders::ByteProvider& bytes,
                                            std::string* log_text) const {
  const loaders::ByteProvider* provider = &bytes;
  const loaders::Environment env = environment();
  if (request.canceled != nullptr && request.canceled->load()) return fail(Errc::Io, std::string(kCanceled));

  std::vector<loaders::SupportedSpecs> supported;
  if (request.spec) {
    // The dialog's choice.
  } else if (!request.loader.empty()) {
    const loaders::Loader* l = named_loader(request.loader, profile_);
    if (l == nullptr) return fail(Errc::NotFound, "no native loader " + request.loader);
    try {
      auto specs = l->find_load_specs(*provider, env);
      if (!specs.empty()) supported.push_back({l, std::move(specs)});
    } catch (const loaders::IoError&) {
    }
  } else {
    supported = loaders::supported_load_specs(*provider, env);
  }
  auto spec = request.spec ? request.spec : loaders::choose_load_spec(supported, languages_, request.language, request.compiler_spec);
  if (!spec) return fail(Errc::Unsupported, "No load spec found for import file: " + provider->name());
  const loaders::Loader* loader = loaders::find_loader(spec->loader);
  if (loader == nullptr) return fail(Errc::Internal, "no loader " + spec->loader);
  if (!spec->complete()) return fail(Errc::InvalidArgument, "Load spec is incomplete");
  const lang::LanguageDescription* description = languages_.find(spec->language);
  if (description == nullptr) return fail(Errc::NotFound, "no language " + spec->language);
  auto language = loaders::Language::open(*description, spec->compiler_spec);
  if (!language) return std::unexpected(language.error());

  ImportResult result;
  result.loader = std::string(loader->name());
  result.spec = *spec;
  result.options = request.options ? *request.options : loader->default_options(*provider, *spec, language->get(), nullptr);
  if (!request.options) {
    if (auto r = apply_arguments(result.options, request, language->get(), result.log); !r) return std::unexpected(r.error());
  }

  loaders::MessageLog log;
  loaders::LoadSession session;
  loaders::LoadRequest load{*provider, *spec, result.options, **language, env, log, request.name.empty() ? loader->preferred_file_name(provider->name()) : request.name, nullptr,
                            request.canceled, &session};
  load.settings = &request.loader_settings;
  load.open_related = open_from_disk;
  // The primary's name is known before the load (getPreferredFileName): a name the project has
  // already is refused now, rather than after a load that's thrown away.
  if (request.conflict() == ImportRequest::OnConflict::Refuse) {
    const auto [folder, file_name] = program_destination(request.folder, {}, load.program_name, true);
    if (file_there(project, folder, file_name)) return fail(Errc::InvalidArgument, "Found conflicting program file in project: " + project::join_path(folder, file_name));
  }
  Factory factory(project, request, languages_, profile_, store_, loader->name(), log, *provider);
  Result<void> loaded = fail(Errc::Internal, "not loaded");
  // AbstractLibrarySupportLoader.loadProgram's doLoad and what follows it; other loaders say
  // neither.
  if (loader->supports_libraries()) log.append("Loading " + provider->qualified_fsrl() + "...");
  try {
    loaded = loader->load(load, factory);
  } catch (const loaders::IoError& e) {
    return fail(Errc::Parse, provider->name() + ": " + e.what());
  }
  if (!loaded) return std::unexpected(loaded.error());
  if (loader->supports_libraries()) log.append("------------------------------------------------\n");

  // loadProgram's libraries, then for every program made, the processor's labels, then the
  // post-load fixups; what was only loaded for them goes.
  LibraryLinker linker(project, languages_, profile_, log);
  linker.versioned(loader->versioned_frameworks());
  std::optional<LibraryQueue> queue;
  std::vector<std::unique_ptr<Loaded>> libraries;
  std::optional<ordinals::Lookup> lookup;
  if (loader->ordinal_lookup(result.options)) {
    lookup.emplace(ordinals::Dirs{request.symbols.shipped, request.symbols.ghidra_user, request.symbols.own, request.symbols.write_ghidra});
  }
  const int size = description->size;
  if (loader->supports_libraries() && !factory.made().empty()) {
    queue.emplace(LibraryQueue::Context{project, languages_, profile_, store_, env, *loader, *spec, **language, result.options, request, log, linker,
                                        lookup ? &*lookup : nullptr, size, &session});
    try {
      auto found = queue->run(*factory.made().front(), *provider);
      if (!found) return std::unexpected(found.error());
      libraries = std::move(*found);
    } catch (const loaders::IoError& e) {
      return fail(Errc::Io, e.what());
    }
  }
  // LibraryLookupTable.cleanup in AbstractProgramLoader.load's finally (postLoadCleanup), whose try
  // starts once loadProgram, the libraries' loads with it, has returned: from here the temporary
  // .exports files go when the load ends, however it ends, before anything's saved.
  struct LookupCleanup {
    bool ordinal_support;
    ~LookupCleanup() {
      if (ordinal_support) ordinals::Lookup::cleanup();
    }
  } cleanup{loader->supports_ordinals()};
  std::vector<LibraryLinker::Made> made, saveable;
  for (const auto& m : factory.made()) made.push_back({m->name(), with_slash(parent_folder(m->path())), m.get()});
  saveable = made;
  for (const auto& lib : libraries) {
    made.push_back({lib->name, lib->folder, &lib->program()});
    if (!lib->temporary) saveable.push_back(made.back());
    if (lib->temporary) linker.ignore(lib->program().path());
  }
  const auto merge = [&]() {
    for (const auto& lib : libraries) lib->merge_into(log);
  };
  for (const LibraryLinker::Made& m : made) {
    if (auto r = m.program->post_load(result.options); !r) return std::unexpected(r.error());
    merge();
  }
  if (queue && loader->performs_reexports(result.options)) {
    // MachoLoader.postLoadProgramFixups: every program made, re-exported libraries' thunks, before
    // the linking. What fails ends that program's.
    const std::vector<std::string> folders = queue->search_folders();
    queue->search_paths_again(*provider);
    std::vector<std::pair<const loaders::ByteProvider*, const loaders::LoadSpec*>> sources;
    for (std::size_t i = 0; i < factory.made().size(); ++i) sources.emplace_back(provider, &*spec);
    for (const auto& lib : libraries) sources.emplace_back(lib->provider.get(), &lib->spec);
    for (std::size_t i = 0; i < made.size(); ++i) {
      const auto paths = loader->reexported_libraries(*sources[i].first, *sources[i].second, env);
      if (auto r = reexport(*made[i].program, paths, made, folders, linker, spec->language, queue->compare(), profile_); !r) log.append(r.error().message);
      merge();
    }
  }
  if (lookup) {
    // AbstractOrdinalSupportLoader.postLoadProgramFixups' ordinal fixups, before the linking.
    for (const LibraryLinker::Made& m : saveable) {
      if (auto r = apply_ordinals(*m.program, *lookup, size, log); !r) return std::unexpected(r.error());
      merge();
    }
  }
  if (queue && queue->linking()) {
    const std::vector<std::string> folders = queue->search_folders();
    queue->search_paths_again(*provider);
    for (const LibraryLinker::Made& m : saveable) {
      if (auto r = linker.link(*m.program, saveable, folders, spec->language, queue->compare()); !r) return std::unexpected(r.error());
    }
  }
  if (queue && loader->resolves_external_symbols()) {
    linker.use_made(made);
    for (const LibraryLinker::Made& m : made) {
      // ExternalSymbolResolver names a program by addProgramToFixup's key, its folder and name run
      // together (a mirrored library's "//lib/…").
      if (auto r = linker.resolve(*m.program, m.folder + m.name); !r) return std::unexpected(r.error());
    }
  }
  // The monitor's last check before the save: a canceled import leaves nothing behind.
  if (request.canceled != nullptr && request.canceled->load()) return fail(Errc::Io, std::string(kCanceled));
  if (loader->supports_ordinals()) ordinals::Lookup::cleanup();
  // What fails at the save (Loaded.save) does so after ProgramLoader echoed the load's log, and
  // what was saved before it stays.
  const auto unsaved = [&](const Error& e) -> Result<ImportResult> {
    merge();
    if (log_text != nullptr) *log_text = log.text();
    return std::unexpected(e);
  };
  // HeadlessAnalyzer.processFileWithImport: a primary whose memory's initialized address set is
  // empty (no block that isn't mapped is initialized; a mapped one only counts over one that is)
  // isn't saved, nor anything else the load made.
  // HeadlessAnalyzer.processFileWithImport's order: the conflict check over every program,
  // then "No memory blocks", then the save.
  auto to_save = check_load(project, request, saveable, libraries, result);
  if (!to_save) return unsaved(to_save.error());
  if (request.headless && !factory.made().empty()) {
    const auto& blocks = factory.made().front()->program().blocks();
    if (std::ranges::none_of(blocks, [](const program::MemoryBlock& b) { return !b.mapped() && b.initialized(); })) {
      // The FSRL it was imported by: a file named on the command line plain, one a walk came to
      // (processFS's getFullyQualifiedFSRL) with its MD5s.
      return unsaved(Error{Errc::Unsupported, "Error: No memory blocks were defined for file " + (request.walked ? provider->qualified_fsrl() : provider->fsrl())});
    }
  }
  if (auto r = save_load(project, *to_save, libraries, result); !r) return unsaved(r.error());
  merge();
  for (const std::string& line : log.lines()) result.log.push_back(line);
  result.log_text = log.text();
  if (log_text != nullptr) *log_text = result.log_text;
  return result;
}


std::optional<std::string> Importer::taken(const project::Project& project, const ImportRequest& request) const {
  // import_bytes' name: the request's, else the loader's getPreferredFileName of the file's.
  std::string name = request.name;
  if (name.empty()) {
    const std::string loader_name = request.spec ? request.spec->loader : request.loader;
    const loaders::Loader* loader = loader_name.empty() ? nullptr : loaders::find_loader(loader_name);
    const std::string file = request.file.filename().string();
    name = loader != nullptr ? loader->preferred_file_name(file) : file;
  }
  const auto [folder, file_name] = program_destination(request.folder, {}, name, true);
  if (!file_there(project, folder, file_name)) return std::nullopt;
  return project::join_path(folder, file_name);
}

Result<std::unique_ptr<program::Program>> open_library_program(const std::optional<project::FileEntry>& file, const std::string& path,
                                                              const lang::LanguageRegistry& languages, const compat::Profile& profile) {
  if (!file) return fail(Errc::NotFound, "Dangling external path: " + path);
  if (file->item.content_type != "Program") return fail(Errc::InvalidArgument, "Referenced external program is not a program: " + path);
  auto database = db::Database::open(file->item.data_dir, {});
  if (!database) return std::unexpected(database.error());
  return program::Program::open(std::move(*database), file->name, languages, profile);
}

Result<std::set<std::string>> exported_names(const program::Program& library) {
  auto symbols = program::SymbolTable::load(library);
  auto references = program::ReferenceTable::load(library);
  if (!symbols || !references) return fail(Errc::Io, "unreadable symbols");
  const std::set<program::Address> entries(references->entry_points().begin(), references->entry_points().end());
  std::set<std::string> out;
  for (const program::Symbol& s : symbols->all()) {
    const std::string type = symbols->type_name(s);
    if (s.parent != 0 || (type != "Label" && type != "Function") || !entries.contains(s.address)) continue;
    out.insert(symbols->name(s));
  }
  return out;
}

}  // namespace geryon::importer
