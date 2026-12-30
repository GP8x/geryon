#include "msvc/context.hh"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <system_error>

#include "archives.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::msvc {

namespace {

using edit::DataType;
using K = edit::DataType::Kind;

constexpr std::string_view kIllegalArgument = "java.lang.IllegalArgumentException";
constexpr std::string_view kPeFormat = "Portable Executable (PE)";
constexpr std::string_view kCoffFormat = "Common Object File Format (COFF)";
// The run's shared state, kept in the manager's address maps so every analyzer of the run sees it
// (RttiUtil.vftableMap, a static cache of Java's keyed by the Program).
constexpr std::string_view kVftableFound = "RttiUtil.vftableMap";
constexpr std::string_view kVftableSearched = "RttiUtil.vftableMap.searched";

std::string hex(std::uint64_t v) {
  char buffer[24];
  std::snprintf(buffer, sizeof buffer, "%llx", static_cast<unsigned long long>(v));
  return buffer;
}

std::int64_t now_ms() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count(); }

}  // namespace

bool visual_studio_or_clang_pe(const program::Program& p) {
  const std::string compiler = p.option("Program Information", "Compiler").value_or("unknown");
  return p.option("Program Information", "Executable Format").value_or("") == kPeFormat && (compiler == "visualstudio:unknown" || compiler == "clang:unknown");
}

Context::Context(Manager& manager, std::string analyzer)
    : m_(manager), analyzer_(std::move(analyzer)), pointer_size_(manager.program().pointer_size()), maker_(std::make_unique<edit::TypeMaker>(manager.editor())) {}

Context::~Context() {
  // The pointer typedefs made here aren't the maker's: their graphs are cut as its are.
  for (const DataTypePtr& t : typedefs_) t->target.reset();
  edit::release_archive_types(archive_made_);
  maker_->release();
}

void Context::check_canceled() {
  if (m_.monitor().canceled()) throw Canceled();
}

Address Context::image_base() { return program().image_base(); }

std::string Context::str(Address a) { return program::ghidra_address_string(a); }

Address Context::add(Address a, std::int64_t d) {
  if (d == 0) return a;
  if (d < 0) {
    if (d == INT64_MIN) throw AddressOutOfBounds("Address Overflow in subtract: " + str(a));
    return subtract(a, -d);
  }
  const auto u = static_cast<std::uint64_t>(d);
  const std::uint64_t result = a.offset + u;
  if (result > a.space->max_offset() || result < a.offset) throw AddressOutOfBounds("Address Overflow in add: " + str(a) + " + 0x" + hex(u));
  return {a.space, result};
}

Address Context::subtract(Address a, std::int64_t d) {
  if (d == 0) return a;
  if (d < 0) {
    if (d == INT64_MIN) throw AddressOutOfBounds("Address Overflow in subtract: " + str(a));
    return add(a, -d);
  }
  const auto u = static_cast<std::uint64_t>(d);
  if (u > a.offset) throw AddressOutOfBounds("Address Overflow in subtract: " + str(a) + " - 0x" + hex(u));
  return {a.space, a.offset - u};
}

Address Context::add_wrap(Address a, std::uint64_t d) {
  const std::uint64_t max = a.space->max_offset();
  std::uint64_t result = a.offset + d;
  if (max != ~std::uint64_t{0}) result &= max;  // truncateOffset of a space of fewer than 64 bits
  return {a.space, result};
}

// Memory.

const program::MemoryBlock* Context::block(Address a) { return program().block_at(a); }

const program::MemoryBlock* Context::block_named(std::string_view name) {
  for (const program::MemoryBlock& b : program().blocks()) {
    if (b.name == name) return &b;
  }
  return nullptr;
}

bool Context::loaded_and_initialized(Address a) {
  const program::MemoryBlock* b = block(a);
  return b != nullptr && b->initialized() && a.space->is_loaded();
}

std::vector<std::uint8_t> Context::bytes(Address a, int n) { return model().bytes(a, n); }

std::optional<std::uint64_t> Context::read_unsigned(Address a, int size) {
  const std::vector<std::uint8_t> b = bytes(a, size);
  if (static_cast<int>(b.size()) != size) return std::nullopt;
  std::uint64_t v = 0;
  if (program().big_endian()) {
    for (int i = 0; i < size; ++i) v = (v << 8) | b[static_cast<std::size_t>(i)];
  } else {
    for (int i = size; i-- > 0;) v = (v << 8) | b[static_cast<std::size_t>(i)];
  }
  return v;
}

std::optional<std::int32_t> Context::read_int(Address a) {
  const auto v = read_unsigned(a, 4);
  if (!v) return std::nullopt;
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(*v));
}

void Context::check_bytes(Address a, int length) {
  // Memory.getBytes throws where it can't read the first byte, and otherwise says how many it read.
  const std::size_t read = bytes(a, length).size();
  if (read == 0 && length > 0) throw InvalidDataType("Couldn't read " + std::to_string(length) + " bytes at " + str(a) + ".");
  if (static_cast<int>(read) != length) {
    throw InvalidDataType("Only read " + std::to_string(read) + " bytes when trying to read " + std::to_string(length) + ".");
  }
}

std::optional<Address> Context::pointer_value(Address a, int size) {
  if (size <= 0 || size > 8) return std::nullopt;
  const auto v = read_unsigned(a, size);
  if (!v) return std::nullopt;
  // targetSpace.getAddress(offset, true): an offset the space can't hold is no address.
  if (*v > a.space->max_offset()) return std::nullopt;
  return Address{a.space, *v};
}

std::optional<Address> Context::absolute_address(Address a) { return pointer_value(a, pointer_size_); }

std::optional<Address> Context::image_base_offset(Address a) {
  const auto v = read_unsigned(a, 4);
  if (!v || *v == 0) return std::nullopt;  // a 0 offset is no pointer
  return add_wrap(image_base(), *v);
}

std::optional<Address> Context::referenced_address(Address a) {
  // A pointer of no manager has the default organization's 4 bytes.
  return is_64bit() ? image_base_offset(a) : pointer_value(a, 4);
}

bool Context::instruction_in(Address start, Address end) {
  if (model().instruction_over(start)) return true;
  const auto next = model().next_instruction(start);
  return next && *next <= end;
}

bool Context::defined_data_in(Address start, Address end) {
  if (model().defined_data_containing(start) != nullptr) return true;
  const auto& data = model().defined_data();
  const auto it = data.upper_bound(start);
  return it != data.end() && it->first <= end;
}

// Edits.

void Context::edit(const std::function<Result<void>()>& body) {
  if (auto r = m_.step(analyzer_, body); !r) throw EditFailure(r.error());
}

Result<void> Context::attempt(const std::function<Result<void>()>& body) {
  auto r = m_.step(analyzer_, body);
  if (!r && (r.error().code == Errc::Internal || r.error().code == Errc::Io)) throw EditFailure(r.error());
  return r;
}

int Context::imported() const { return m_.model().symbols().imported_source; }
int Context::analysis() const { return m_.model().symbols().analysis_source; }

void Context::error_bookmark(Address a, const std::string& message) {
  edit([&] { return editor().set_bookmark(a, "Error", "Data", message); });
}

std::optional<std::string> Context::comment(Address a, edit::CommentKind kind) { return must(editor().comment(a, kind)); }

void Context::set_comment(Address a, edit::CommentKind kind, const std::string& text) {
  edit([&] { return editor().set_comment(a, kind, text); });
}

int Context::boolean_type() {
  const auto id = compat::Profile::lookup(program().profile().option_types, "BOOLEAN_TYPE");
  if (!id) throw EditFailure(Error{Errc::Unsupported, "the profile has no option types"});
  return *id;
}

void Context::set_program_boolean(const std::string& name, bool value) {
  const int type = boolean_type();
  edit([&] { return editor().set_option("Program Information", name, type, value ? "true" : "false"); });
}

// Symbols.

std::optional<std::int64_t> Context::symbol(Address a, const std::string& name, std::int64_t parent) {
  return must(editor().find_symbol(a, name, parent));
}

std::vector<const program::Symbol*> Context::symbols_at(Address a) {
  std::vector<const program::Symbol*> out;
  const auto& by_address = model().symbols_by_address();
  if (const auto it = by_address.find(a); it != by_address.end()) out = it->second;
  std::ranges::sort(out, {}, &program::Symbol::id);
  return out;
}

std::string Context::name(const program::Symbol& s) { return model().symbols().name(s); }

std::int64_t Context::parent(const program::Symbol& s) { return model().symbols().parent_namespace(s); }

bool Context::deleted(std::int64_t id) { return id != 0 && model().symbols().find(id) == nullptr; }

int Context::symbol_type(std::int64_t id) {
  if (id == 0) return model().symbols().namespace_type;
  const program::Symbol* s = model().symbols().find(id);
  return s != nullptr ? s->type : -1;
}

std::int64_t Context::create_label(Address a, const std::string& name, std::int64_t parent, int source, bool primary) {
  std::int64_t id = 0;
  auto r = attempt([&]() -> Result<void> {
    auto made = editor().create_label(a, name, parent, source);
    if (!made) return std::unexpected(made.error());
    id = *made;
    if (primary) {
      if (auto p = editor().set_primary(id); !p) return std::unexpected(p.error());
    }
    return {};
  });
  if (!r) throw InvalidInput(r.error().message);
  return id;
}

std::optional<std::int64_t> Context::find_namespace(std::int64_t parent, const std::string& name) {
  return must(editor().find_namespace(parent, name, false));
}

std::int64_t Context::get_or_create_namespace(std::int64_t parent, const std::string& name, int source) {
  // getFirstSymbol of a namespace or class of the name; a library of it is a duplicate name.
  if (const auto found = find_namespace(parent, name)) {
    if (symbol_type(*found) != model().symbols().library_type) return *found;
    throw DuplicateName("A Library symbol with name " + name + " already exists");
  }
  std::int64_t id = 0;
  auto r = attempt([&]() -> Result<void> {
    auto made = editor().create_namespace(parent, name, source);
    if (!made) return std::unexpected(made.error());
    id = *made;
    return {};
  });
  if (!r) throw InvalidInput(r.error().message);
  return id;
}

std::int64_t Context::convert_to_class(std::int64_t ns) {
  if (symbol_type(ns) == model().symbols().class_type) return ns;
  // The global namespace and a library can't be one: Java's IllegalArgumentException.
  if (ns == 0 || symbol_type(ns) == model().symbols().library_type) {
    const program::Symbol* s = model().symbols().find(ns);
    throw JavaError(std::string(kIllegalArgument), "May not convert namespace to class: " + (s != nullptr ? model().symbols().path(*s) : std::string("Global")));
  }
  std::int64_t id = 0;
  edit([&]() -> Result<void> {
    auto made = editor().convert_to_class(ns);
    if (!made) return std::unexpected(made.error());
    id = *made;
    return {};
  });
  return id;
}

std::string Context::replace_invalid_chars(std::string_view name) { return program().profile().replace_invalid_symbol_chars(name); }

// Types.

DataTypePtr Context::builtin(std::string_view java_class) {
  DataTypePtr t = maker_->builtin(java_class);
  if (t == nullptr) throw EditFailure(Error{Errc::Unsupported, "the profile has no built-in " + std::string(java_class)});
  return t;
}

int Context::length(const DataTypePtr& t) { return maker_->length(*t); }

int Context::alignment(const DataTypePtr& t) { return maker_->alignment(*t); }

std::vector<std::string> Context::category(const DataType& t) {
  const DataType* base = &t;
  for (int depth = 0; base != nullptr && (base->kind == K::Pointer || base->kind == K::Array) && depth < 64; ++depth) base = base->target.get();
  if (base == nullptr || base->kind == K::Default || base->kind == K::BitField) return {};
  return base->category;
}

DataTypePtr Context::packed_structure(const std::string& name, int pack) {
  // getAlignedPackedStructure: packing on, then the explicit value.
  DataTypePtr s = maker_->structure({}, name, 0);
  maker_->set_default_packing(*s);
  if (auto r = maker_->set_explicit_packing(*s, pack); !r) throw JavaError(std::string(kIllegalArgument), r.error().message);
  return s;
}

void Context::add(const DataTypePtr& composite, const DataTypePtr& type, const std::string& name, const std::optional<std::string>& comment, int length) {
  if (auto r = maker_->add(*composite, type, length, name, comment); !r) throw JavaError(std::string(kIllegalArgument), r.error().message);
}

void Context::replace(const DataTypePtr& structure, int ordinal, const DataTypePtr& type, const std::string& name, const std::optional<std::string>& comment) {
  if (auto r = maker_->replace(*structure, ordinal, type, length(type), name, comment); !r) throw JavaError(std::string(kIllegalArgument), r.error().message);
}

DataTypePtr Context::pointer(const DataTypePtr& target, int length) {
  auto r = maker_->pointer(target, length);
  if (!r) throw JavaError(std::string(kIllegalArgument), r.error().message);
  return *r;
}

DataTypePtr Context::array(const DataTypePtr& element, int count, int element_length) {
  auto r = maker_->array(element, count, element_length);
  if (!r) throw JavaError(std::string(kIllegalArgument), r.error().message);
  return *r;
}

DataTypePtr Context::typedef_of(const std::string& name, const DataTypePtr& base, const std::vector<std::string>& category) {
  auto r = maker_->typedef_type(category, name, base);
  if (!r) throw JavaError(std::string(kIllegalArgument), r.error().message);
  return *r;
}

DataTypePtr Context::ibo32_pointer_typedef(const DataTypePtr& referenced) {
  // new PointerTypedef(null, referenced, 4, referenced's manager, IMAGE_BASE_RELATIVE): auto-named
  // from the pointer and its setting, in the referenced type's category.
  DataTypePtr ptr = pointer(referenced, 4);
  auto out = std::make_shared<DataType>();
  out->kind = K::Typedef;
  out->auto_named = true;
  out->pointer_type = 1;  // PointerType.IMAGE_BASE_RELATIVE
  out->target = ptr;
  out->category = referenced != nullptr ? category(*referenced) : std::vector<std::string>{};
  out->name = edit::TypeMaker::name_of(*ptr) + " __((image-base-relative))";
  out->last_change = now_ms();
  out->managed = referenced != nullptr && (referenced->managed || referenced->program_id.has_value());
  typedefs_.push_back(out);
  return out;
}

DataTypePtr Context::reference_type(const DataTypePtr& referred) { return is_64bit() ? builtin("IBO32DataType") : pointer(referred); }

DataTypePtr Context::find_matching_in_program(const DataTypePtr& comparison) {
  const std::string name = edit::TypeMaker::name_of(*comparison);
  // The type at the same path, whatever it is.
  if (DataTypePtr same = must(maker_->find(category(*comparison), name))) return same;
  const program::DataTypeManager& types = model().types();
  const int wanted = length(comparison);
  for (const program::DataTypeRecord* r : types.named_like(name)) {
    if (types.length(r->id) != wanted) continue;
    if (must(editor().equivalent(r->id, comparison))) return must(maker_->stored(r->id));
  }
  return nullptr;
}

const program::DataTypeManager* Context::archive() {
  if (archive_opened_) return archive_;
  archive_opened_ = true;
  // DataTypeArchiveUtility.getArchiveList: windows_vs12 for a PE, or a COFF that Visual Studio made;
  // getWinDTM takes only those.
  const std::string format = program().option("Program Information", "Executable Format").value_or("");
  const bool visual_studio = block_named(".drectve") != nullptr || block_named(".debug$S") != nullptr;
  if (format != kPeFormat && !(format == kCoffFormat && visual_studio)) return nullptr;
  const std::string name = program().addresses().default_space()->bits == 64 ? "windows_vs12_64" : "windows_vs12_32";
  // findArchiveFile: the application's archive of that name, opened once a run (the service's).
  const auto found = find_archive_file(m_.install(), name);
  if (!found) return nullptr;
  // An archive that won't open is none (the IOException getMatchingDataType ignores).
  auto opened = m_.archive(*found);
  if (!opened) return nullptr;
  archive_ = (*opened)->types.get();
  return archive_;
}

DataTypePtr Context::find_matching_in_archive(const DataTypePtr& comparison) {
  const program::DataTypeManager* types = archive();
  if (types == nullptr) return nullptr;
  const std::string name = edit::TypeMaker::name_of(*comparison);
  std::string path;
  for (const std::string& part : category(*comparison)) path += "/" + part;
  path += "/" + name;
  // getDataType(categoryPath, name), then findDataTypes(name): both among the types of that name.
  // What's found is clone(programDTM) of the archive's type: as the archive holds it, its source
  // kept.
  const std::vector<const program::DataTypeRecord*> named = types->named_like(name);
  for (const program::DataTypeRecord* r : named) {
    if (r->name == name && types->path(r->id) == path) return must(edit::archive_type(*types, r->id, archive_made_));
  }
  const int wanted = length(comparison);
  for (const program::DataTypeRecord* r : named) {
    if (types->length(r->id) != wanted) continue;
    DataTypePtr candidate = must(edit::archive_type(*types, r->id, archive_made_));
    if (must(editor().equivalent(candidate, comparison))) return candidate;
  }
  return nullptr;
}

DataTypePtr Context::matching(const DataTypePtr& comparison) {
  if (DataTypePtr found = find_matching_in_program(comparison)) return found;
  if (DataTypePtr found = find_matching_in_archive(comparison)) return found;
  return comparison;
}

DataTypePtr Context::type_once(const std::string& key, const std::function<DataTypePtr()>& make) {
  // Types come and go only by resolving here, or by what other edits resolve: a count that's
  // moved means something new is there to be found.
  const std::size_t now = model().types().all().size();
  if (now != types_seen_) {
    types_once_.clear();
    types_seen_ = now;
  }
  if (const auto it = types_once_.find(key); it != types_once_.end()) return it->second;
  DataTypePtr made = make();
  types_once_.insert_or_assign(key, made);
  return made;
}

DataTypePtr Context::eh_state_type() {
  return type_once("__ehstate_t", [&] { return matching(typedef_of("__ehstate_t", builtin("IntegerDataType"))); });
}

DataTypePtr Context::pointer_displacement_type() {
  return type_once("ptrdiff_t", [&] { return matching(typedef_of("ptrdiff_t", builtin("IntegerDataType"))); });
}

DataTypePtr Context::pmd_type() {
  return type_once("PMD", [&] {
    const DataTypePtr dt = is_64bit() ? builtin("IntegerDataType") : pointer_displacement_type();
    const DataTypePtr s = packed_structure("PMD", 4);
    add(s, dt, "mdisp", std::nullopt, 4);
    add(s, dt, "pdisp", std::nullopt, 4);
    add(s, dt, "vdisp", std::nullopt, 4);
    return matching(s);
  });
}

DataTypePtr Context::resolve(const DataTypePtr& type) {
  if (type->program_id) return type;
  DataTypePtr resolved;
  edit([&]() -> Result<void> {
    auto r = maker_->resolve(type, edit::ConflictHandler::Default);
    if (!r) return std::unexpected(r.error());
    resolved = *r;
    return {};
  });
  return resolved;
}

void Context::create_data(Address a, const DataTypePtr& resolved, bool clear_all) {
  const edit::ClearData clear = clear_all ? edit::ClearData::All : edit::ClearData::Undefined;
  auto r = attempt([&] { return editor().apply_data(a, edit::TypeSpec::stored(*resolved->program_id), model(), clear); });
  if (!r) throw CodeUnitInsertion(r.error().message);
}

// EHDataTypeUtilities.

void Context::plate_comment_if_needed(const std::string& prefix, const std::string& name, const std::string& suffix, Address a, const ApplyOptions& options) {
  const std::optional<std::string> existing = comment(a, edit::CommentKind::Plate);
  if (!options.create_comments) return;
  if (existing && existing->find(name) != std::string::npos) return;
  const std::string applied = (existing ? *existing + "\n" : std::string()) + prefix + name + suffix;
  set_comment(a, edit::CommentKind::Plate, applied);
}

std::optional<std::int64_t> Context::symbol_if_needed(std::optional<std::int64_t> ns, const std::string& name, Address a, const ApplyOptions& options) {
  if (!options.create_label) return std::nullopt;
  const std::string label = replace_invalid_chars(name);
  for (const program::Symbol* s : symbols_at(a)) {
    // getParentNamespace().equals(null) is false.
    if (this->name(*s).find(label) != std::string::npos && ns && parent(*s) == *ns) return std::nullopt;
  }
  return create_label(a, label, ns.value_or(0), imported(), true);
}

std::optional<std::int64_t> Context::address_symbol_if_needed(const std::string& prefix, Address a) {
  // getPrimarySymbol: a stored one, else the dynamic one references make, which is a default.
  const program::Symbol* primary = model().primary_symbol(a);
  if (primary != nullptr && primary->source != model().symbols().default_source) return std::nullopt;
  // SymbolUtilities.getAddressAppendedName, the address's ':' made '_'.
  std::string where = str(a);
  std::ranges::replace(where, ':', '_');
  return create_label(a, prefix + "@" + where, 0, analysis(), false);
}

bool Context::function_if_needed(Address a) {
  const Address normalized = PseudoDisassembler::normalized(program(), a);
  if (!model().is_instruction(normalized)) {
    const Address at = must(set_target_context(m_, a));
    program::AddressSet start;
    start.add(at);
    DisassembleCommand command(start, std::nullopt, true, true);
    if (auto r = command.apply(m_); !r) throw EditFailure(r.error());
    if (command.disassembled().empty()) return false;  // "Failed to disassemble at", logged only
  }
  if (model().function_at(normalized) == nullptr) {
    if (!must(create_function(m_, normalized))) return false;  // "Failed to create function at", logged only
  }
  return true;
}

bool Context::valid_for_function(Address a) {
  if (!loaded_and_initialized(a)) return false;
  // An instruction there, or undefined data.
  if (model().is_instruction(a)) return true;
  return !model().defined_unit(a);
}

const DataType::Component& Context::component(const DataTypePtr& type, int ordinal, Address base) {
  // getComponent: a structure, or a typedef of one.
  const DataTypePtr& s = edit::TypeMaker::typedef_base(type);
  if (s == nullptr || s->kind != K::Structure) {
    throw JavaError(std::string(kIllegalArgument), "Data type " + edit::TypeMaker::name_of(*type) + " must be a structure or a typedef on a structure.");
  }
  for (const DataType::Component& c : s->components) {
    if (c.ordinal == ordinal) return c;
  }
  throw JavaError(std::string(kIllegalArgument), "Couldn't get component " + std::to_string(ordinal) + " of " + edit::TypeMaker::name_of(*type) + " @ " + str(base) + ".");
}

Address Context::component_location(const DataTypePtr& type, int ordinal, Address base) {
  const DataType::Component& c = component(type, ordinal, base);
  try {
    return add(base, c.offset);
  } catch (const AddressOutOfBounds&) {
    const DataTypePtr& s = edit::TypeMaker::typedef_base(type);
    throw JavaError(std::string(kIllegalArgument), "Can't get component " + std::to_string(ordinal) + " from memory buffer for data type " + edit::TypeMaker::name_of(*s) + ".");
  }
}

std::optional<Address> Context::component_address(const DataTypePtr& type, int ordinal, Address base) {
  const DataType::Component& c = component(type, ordinal, base);
  const Address at = add(base, c.offset);
  // The component's value: a pointer's, or an image-base-relative one's (IBO32 and the pointer
  // typedefs with that setting).
  const DataType* t = c.type.get();
  int pointer_type = 0;
  for (int depth = 0; t != nullptr && t->kind == K::Typedef && depth < 64; ++depth) {
    if (t->pointer_type != 0) pointer_type = t->pointer_type;
    t = t->target.get();
  }
  const bool ibo32 = t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->class_name == "ghidra.program.model.data.IBO32DataType";
  if (ibo32 || (t != nullptr && t->kind == K::Pointer && pointer_type == 1)) return image_base_offset(at);
  if (t != nullptr && t->kind == K::Pointer) return pointer_value(at, c.length);
  throw JavaError(std::string(kIllegalArgument), "Component " + std::to_string(ordinal) + " of " + edit::TypeMaker::name_of(*type) + " is a " +
                                                     (c.type != nullptr ? edit::TypeMaker::name_of(*c.type) : std::string("undefined")) +
                                                     " data type, which doesn't produce an Address value.");
}

std::int64_t Context::component_scalar(const DataTypePtr& type, int ordinal, Address base) {
  const DataType::Component& c = component(type, ordinal, base);
  const Address at = add(base, c.offset);
  const DataTypePtr& t = edit::TypeMaker::typedef_base(c.type);
  const bool integer = t != nullptr && t->kind == K::BuiltIn && t->builtin != nullptr && t->builtin->is_signed >= 0 && c.length > 0 && c.length <= 8;
  if (!integer) {
    throw JavaError(std::string(kIllegalArgument), "Component " + std::to_string(ordinal) + " of " + edit::TypeMaker::name_of(*type) + " is a " +
                                                       (c.type != nullptr ? edit::TypeMaker::name_of(*c.type) : std::string("undefined")) +
                                                       " data type, which doesn't produce a Scalar value.");
  }
  // getValue gives no Scalar where the bytes can't be read: Java's NullPointerException.
  const auto v = read_unsigned(at, c.length);
  if (!v) throw JavaError("java.lang.NullPointerException", "no value for component " + std::to_string(ordinal) + " at " + str(at));
  if (t->builtin->is_signed == 1 && c.length < 8) {
    const int spare = 64 - 8 * c.length;
    return static_cast<std::int64_t>(*v << spare) >> spare;
  }
  return static_cast<std::int64_t>(*v);
}

// The run's shared state.

std::optional<std::optional<Address>> Context::cached_type_info_vftable() {
  if (m_.address_map(std::string(kVftableSearched)).empty()) return std::nullopt;
  const program::AddressSet& found = m_.address_map(std::string(kVftableFound));
  if (found.empty()) return std::optional<Address>{};
  return std::optional<Address>{found.first()};
}

void Context::cache_type_info_vftable(std::optional<Address> found) {
  // Any address marks the search as made.
  m_.address_map(std::string(kVftableSearched)).add(found.value_or(image_base()));
  if (found) m_.address_map(std::string(kVftableFound)).add(*found);
}

}  // namespace geryon::analysis::msvc
