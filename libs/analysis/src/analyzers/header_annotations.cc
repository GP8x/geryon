// AbstractBinaryFormatAnalyzer, what its commands share of FlatProgramAPI, and three of its
// commands: CoffArchiveBinaryAnalysisCommand, CoffBinaryAnalysisCommand and
// AppleSingleDoubleBinaryAnalysisCommand (ghidra.app.cmd.formats).

#include "header_annotations.hh"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <utility>

#include "analyzers.hh"
#include "geryon/formats/apple/apple_single_double.hh"
#include "geryon/formats/coff/archive.hh"
#include "geryon/formats/coff/coff_header.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::headers {

namespace {

constexpr std::string_view kCodeUnitInsertion = "ghidra.program.model.util.CodeUnitInsertionException";
constexpr std::string_view kDuplicateName = "ghidra.util.exception.DuplicateNameException";
constexpr std::string_view kNotFound = "ghidra.util.exception.NotFoundException";
constexpr std::string_view kInvalidInput = "ghidra.util.exception.InvalidInputException";
constexpr std::string_view kOutOfBounds = "ghidra.program.model.address.AddressOutOfBoundsException";
constexpr std::string_view kIllegalArgument = "java.lang.IllegalArgumentException";
constexpr std::string_view kMemoryAccess = "ghidra.program.model.mem.MemoryAccessException";
constexpr std::string_view kClassCast = "java.lang.ClassCastException";
constexpr std::string_view kNotEmpty = "ghidra.util.exception.NotEmptyException";

/// What an editor call can fail with that Java throws as a checked exception: anything but the
/// database's own errors.
bool refused(const Error& e) { return e.code != Errc::Io && e.code != Errc::Internal; }

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

}  // namespace

std::string int_hex(std::int32_t v) { return hex(static_cast<std::uint32_t>(v)); }
std::string long_hex(std::int64_t v) { return hex(static_cast<std::uint64_t>(v)); }

std::string executable_format(const program::Program& p) { return p.option("Program Information", "Executable Format").value_or(""); }

// --- Java's exceptions and MessageLog -------------------------------------------------------------

bool JavaException::is(std::string_view java_class) const {
  if (java_class_ == java_class) return true;
  // The hierarchy as far as what's caught here asks after it.
  static const std::map<std::string_view, std::vector<std::string_view>> kSupers = {
      {"java.io.EOFException", {"java.io.IOException"}},
      {"ghidra.app.util.bin.format.macho.MachException", {}},
      {"ghidra.app.util.bin.format.elf.ElfException", {}},
      {"ghidra.app.util.bin.format.coff.CoffException", {}},
      {"ghidra.app.util.bin.format.macos.MacException", {}},
  };
  if (const auto it = kSupers.find(java_class_); it != kSupers.end()) return std::ranges::find(it->second, java_class) != it->second.end();
  return false;
}

JavaException io_exception(const formats::IoError& e) {
  // A JavaIoError knows its class (an EOFException's); the rest are IOExceptions.
  const std::string text = formats::java_text(e);
  const std::size_t colon = text.find(": ");
  if (colon == std::string::npos) return JavaException(text, std::nullopt);
  return JavaException(text.substr(0, colon), text.substr(colon + 2));
}

void MessageLog::append(std::string message) {
  // StringUtils.isBlank.
  if (std::ranges::all_of(message, [](char c) { return c == ' ' || (c >= '\t' && c <= '\r') || c == '\x1c' || c == '\x1d' || c == '\x1e' || c == '\x1f'; })) return;
  if (count_++ < 500) messages_.push_back(std::move(message));
}

void MessageLog::append_exception(const JavaException& e) {
  // ReflectionUtilities.stackTraceToString: the message on its own line, then the exception as
  // printStackTrace starts it.
  std::string text;
  if (e.message()) text += *e.message() + "\n";
  text += e.text() + "\n";
  append(std::move(text));
}

std::string MessageLog::text() const {
  std::string out;
  if (count_ > 500) out += "There were too many messages to display.\n" + std::to_string(count_ - 500) + " messages have been truncated.\n\n";
  for (const std::string& m : messages_) out += m + "\n";
  return out;
}

// --- types ---------------------------------------------------------------------------------------

std::shared_ptr<const Type> Type::builtin(std::string name) {
  auto t = std::make_shared<Type>();
  t->name = std::move(name);
  return t;
}

std::shared_ptr<Type> Type::structure(std::vector<std::string> category, std::string name) {
  auto t = std::make_shared<Type>();
  t->kind = Kind::Structure;
  t->category = std::move(category);
  t->name = std::move(name);
  return t;
}

std::shared_ptr<Type> Type::union_type(std::vector<std::string> category, std::string name) {
  auto t = structure(std::move(category), std::move(name));
  t->kind = Kind::Union;
  return t;
}

std::shared_ptr<Type> Type::enumeration(std::vector<std::string> category, std::string name, int size) {
  auto t = structure(std::move(category), std::move(name));
  t->kind = Kind::Enum;
  t->size = size;
  return t;
}

std::shared_ptr<const Type> Type::array(std::shared_ptr<const Type> element, int count) {
  auto t = std::make_shared<Type>();
  t->kind = Kind::Array;
  t->element = std::move(element);
  t->count = count;
  return t;
}

std::shared_ptr<const Type> Type::image_base_pointer(std::shared_ptr<const Type> base, std::int64_t mask) {
  auto t = std::make_shared<Type>();
  t->kind = Kind::Typedef;
  // TypedefDataType.generateTypedefName: the base's name and its settings.
  char text[32];
  std::snprintf(text, sizeof text, "%llx", static_cast<unsigned long long>(mask));
  t->name = base->name + " __((image-base-relative,mask(0x" + text + ")))";
  t->element = std::move(base);
  t->pointer_type = 1;
  t->offset_mask = mask;
  return t;
}

Type& Type::add(std::shared_ptr<const Type> type, std::string member, std::string comment, int length) {
  members.push_back({std::move(type), std::move(member), std::move(comment), length, std::nullopt});
  return *this;
}

Type& Type::add_bits(std::shared_ptr<const Type> type, int bits, std::string member, std::string comment) {
  members.push_back({std::move(type), std::move(member), std::move(comment), 0, bits});
  return *this;
}

Type& Type::value(std::string value_name, std::int64_t v, std::string comment) {
  values.push_back({std::move(value_name), v, std::move(comment)});
  return *this;
}

int Type::length(int pointer_size) const {
  switch (kind) {
    case Kind::Builtin: {
      static const std::map<std::string, int, std::less<>> kSizes = {
          {"byte", 1},  {"char", 1},   {"word", 2},   {"dword", 4},  {"qword", 8},  {"ImageBaseOffset32", 4}, {"ImageBaseOffset64", 8},
          {"pointer32", 4}, {"pointer64", 8}, {"sbyte", 1}, {"sword", 2}, {"sdword", 4}, {"sqword", 8}, {"uchar", 1},
          {"int3", 3},  {"uint3", 3},  {"int5", 5},   {"uint5", 5},  {"int6", 6},   {"uint6", 6}, {"int7", 7}, {"uint7", 7},
          {"float", 4}, {"double", 8}, {"undefined1", 1}, {"undefined2", 2}, {"undefined4", 4}, {"undefined8", 8}, {"GUID", 16}};
      if (name == "pointer") return pointer_size;
      if (const auto it = kSizes.find(name); it != kSizes.end()) return it->second;
      return -1;  // dynamic: its member's length
    }
    case Kind::Structure: {
      int total = initial;
      int unit = 0, bits_left = 0;  // a packed structure's bit-fields share their base type's storage
      for (const Member& m : members) {
        const int bytes = m.length > 0 ? m.length : m.type->length(pointer_size);
        if (m.bits) {
          if (*m.bits <= bits_left && unit == bytes) {
            bits_left -= *m.bits;
            continue;
          }
          unit = bytes;
          bits_left = 8 * bytes - *m.bits;
        } else {
          unit = 0;
          bits_left = 0;
        }
        total += bytes;
      }
      return total == 0 ? 1 : total;  // an empty structure is a byte long
    }
    case Kind::Union: {
      int most = 0;
      for (const Member& m : members) most = std::max(most, m.length > 0 ? m.length : m.type->length(pointer_size));
      return most == 0 ? 1 : most;
    }
    case Kind::Enum: return size;
    case Kind::Array: return count * element->length(pointer_size);
    case Kind::Typedef: return element->length(pointer_size);
  }
  return -1;
}

std::string Type::type_name() const {
  if (kind == Kind::Array) return element->type_name() + "[" + std::to_string(count) + "]";
  return name;
}

namespace dt {
TypePtr byte() { return Type::builtin("byte"); }
TypePtr word() { return Type::builtin("word"); }
TypePtr dword() { return Type::builtin("dword"); }
TypePtr qword() { return Type::builtin("qword"); }
TypePtr ascii() { return Type::builtin("char"); }
TypePtr string() { return Type::builtin("string"); }
}  // namespace dt

// --- FlatProgramAPI ------------------------------------------------------------------------------

Flat::Flat(Manager& manager, std::string step_name) : m_(manager), name_(std::move(step_name)) {}

std::optional<Error> Flat::change(const std::function<Result<void>()>& body) {
  std::optional<Error> refusal;
  auto r = m_.step(name_, [&]() -> Result<void> {
    auto done = body();
    if (!done && refused(done.error())) refusal = done.error();
    return done;
  });
  if (refusal) return refusal;
  if (!r) throw Fatal{r.error()};
  return std::nullopt;
}

void Flat::must(const std::function<Result<void>()>& body, std::string_view java_class) {
  if (auto e = change(body)) throw JavaException(std::string(java_class), e->message);
}

Address Flat::to_addr(std::int64_t offset) const {
  // AbstractAddressSpace.makeValidOffset: a 64-bit space takes any long as it is; a smaller one an
  // offset in range, or a negative one no further below than the space is large, taken as an
  // accidental sign extension and put back.
  const program::AddressSpace* space = program().addresses().default_space();
  const std::uint64_t max = space->max_offset();
  if (space->bits >= 64 || (offset >= 0 && static_cast<std::uint64_t>(offset) <= max)) return Address{space, static_cast<std::uint64_t>(offset)};
  if (offset < 0 && static_cast<std::uint64_t>(-(offset + 1)) <= max) return Address{space, static_cast<std::uint64_t>(offset) + max + 1};
  throw JavaException(std::string(kOutOfBounds), "Offset must be between 0x0 and 0x" + hex(max) + ", got 0x" + long_hex(offset) + " instead!");
}

Address Flat::add(Address a, std::int64_t displacement) {
  const std::uint64_t max = a.space->max_offset();
  if (displacement >= 0) {
    const auto d = static_cast<std::uint64_t>(displacement);
    if (d <= max - a.offset) return Address{a.space, a.offset + d};
  } else {
    const std::uint64_t d = 0 - static_cast<std::uint64_t>(displacement);
    if (d <= a.offset) return Address{a.space, a.offset - d};
  }
  throw JavaException(std::string(kOutOfBounds), "Address Overflow in add: " + program::ghidra_address_string(a) + " + 0x" + long_hex(displacement));
}

std::optional<Address> Flat::max_address() const {
  // Memory.getMaxAddress: the last block's end, addresses ordered as Address.compareTo orders them.
  std::optional<Address> out;
  for (const program::MemoryBlock& b : program().blocks()) {
    if (!out || *out < b.end()) out = b.end();
  }
  return out;
}

formats::ByteProvider Flat::provider() const { return default_space_provider(program()); }

formats::ByteProvider default_space_provider(const program::Program& p) {
  // The default space's bytes from 0, block after block while they're initialized and touch.
  const program::AddressSpace* space = p.addresses().default_space();
  std::vector<const program::MemoryBlock*> blocks;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.start.space == space) blocks.push_back(&b);
  }
  std::ranges::sort(blocks, {}, [](const program::MemoryBlock* b) { return b->start.offset; });
  std::vector<std::byte> bytes;
  std::uint64_t next = 0;
  for (const program::MemoryBlock* b : blocks) {
    if (b->start.offset != next || !b->initialized()) break;
    const std::size_t at = bytes.size();
    bytes.resize(at + b->length);
    if (!p.read_block(*b, 0, std::span<std::byte>(bytes).subspan(at))) {
      bytes.resize(at);
      break;
    }
    next = b->start.offset + b->length;
    if (next == 0) break;  // the space's end
  }
  return formats::ByteProvider::from_bytes(std::move(bytes), p.name());
}

std::vector<std::uint8_t> Flat::bytes(Address at, int n) const {
  std::vector<std::uint8_t> out = m_.model().bytes(at, n);
  if (static_cast<int>(out.size()) != n) throw JavaException(std::string(kMemoryAccess), "Unable to read bytes at " + program::ghidra_address_string(at));
  return out;
}

std::int32_t Flat::get_int(Address at) const {
  const std::vector<std::uint8_t> b = bytes(at, 4);
  const bool big = program().big_endian();
  std::uint32_t v = 0;
  for (int i = 0; i < 4; ++i) v |= std::uint32_t{b[static_cast<std::size_t>(big ? 3 - i : i)]} << (8 * i);
  return static_cast<std::int32_t>(v);
}

Result<edit::TypeSpec> Flat::resolve_in_step(const Type& type) {
  edit::Editor& ed = editor();
  switch (type.kind) {
    case Type::Kind::Builtin:
      // Pointer32DataType, Pointer64DataType and PointerDataType resolve as the program's own
      // pointers (to nothing), not built-ins.
      if (type.name == "pointer" || type.name == "pointer32" || type.name == "pointer64") {
        edit::TypeSpec pointer;
        pointer.kind = edit::TypeSpec::Kind::Pointer;
        pointer.count = type.name == "pointer" ? 0 : (type.name == "pointer32" ? 4 : 8);
        return pointer;
      }
      return ed.builtin_type(type.name);
    case Type::Kind::Array: {
      auto element = resolve_in_step(*type.element);
      if (!element) return element;
      return edit::TypeSpec::array(*element, type.count);
    }
    case Type::Kind::Typedef: {
      auto base = resolve_in_step(*type.element);
      if (!base) return base;
      edit::TypeDefinition def;
      def.what = edit::DefinedType::What::Typedef;
      def.name = type.name;
      def.target = *base;
      def.auto_named = true;
      def.pointer_type = type.pointer_type;
      def.offset_mask = type.offset_mask;
      auto id = ed.define_type(def);
      if (!id) return std::unexpected(id.error());
      return edit::TypeSpec::stored(*id);
    }
    case Type::Kind::Enum: {
      edit::TypeDefinition def;
      def.what = edit::DefinedType::What::Enum;
      def.category = type.category;
      def.name = type.name;
      def.length = type.size;
      def.values = type.values;
      auto id = ed.define_type(def);
      if (!id) return std::unexpected(id.error());
      return edit::TypeSpec::stored(*id);
    }
    case Type::Kind::Structure:
    case Type::Kind::Union: {
      edit::TypeDefinition def;
      def.what = type.kind == Type::Kind::Union ? edit::DefinedType::What::Union : edit::DefinedType::What::Structure;
      def.category = type.category;
      def.name = type.name;
      def.length = type.initial;
      def.packing = type.packing;
      for (const Type::Member& m : type.members) {
        auto t = resolve_in_step(*m.type);
        if (!t) return t;
        edit::TypeMember member;
        member.type = *t;
        member.length = m.length;
        member.name = m.name;
        member.comment = m.comment;
        member.bits = m.bits;
        def.members.push_back(std::move(member));
      }
      auto id = ed.define_type(def);
      if (!id) return std::unexpected(id.error());
      return edit::TypeSpec::stored(*id);
    }
  }
  return fail(Errc::Internal, "a type of no kind");
}

Result<edit::TypeSpec> Flat::resolve(const Type& type) {
  edit::TypeSpec out;
  if (auto e = change([&]() -> Result<void> {
        auto t = resolve_in_step(type);
        if (!t) return std::unexpected(t.error());
        out = *t;
        return {};
      })) {
    return std::unexpected(*e);
  }
  return out;
}

namespace {

/// Whether a type holds something CodeManager.addDataReferences makes a reference of.
bool has_pointers(const Type& t) {
  switch (t.kind) {
    case Type::Kind::Builtin:
      return t.name == "pointer" || t.name == "pointer32" || t.name == "pointer64" || t.name == "ImageBaseOffset32" || t.name == "ImageBaseOffset64";
    case Type::Kind::Structure:
    case Type::Kind::Union: return std::ranges::any_of(t.members, [](const Type::Member& m) { return has_pointers(*m.type); });
    case Type::Kind::Array: return has_pointers(*t.element);
    case Type::Kind::Typedef: return t.pointer_type != 0 || has_pointers(*t.element);
    case Type::Kind::Enum: return false;
  }
  return false;
}

}  // namespace

Data Flat::create(Address at, const TypePtr& type, std::optional<int> length) {
  listing::ListingModel& m = model();
  if (const auto unit = m.defined_unit(at); unit && !unit->instruction && unit->first == at) {
    // getDefinedDataAt: data already there stays if its type is equivalent to this one, which
    // resolve would give back; the type isn't kept otherwise.
    const std::optional<std::int64_t> existing = m.data_type_id_at(at);
    bool same = false;
    const auto e = change([&]() -> Result<void> {
      auto t = resolve_in_step(*type);
      if (!t) return std::unexpected(t.error());
      auto id = editor().resolve_type(*t);
      if (!id) return std::unexpected(id.error());
      same = existing && *id == *existing;
      if (!same) return fail(Errc::InvalidArgument, "not the same type");
      return {};
    });
    if (e && !same && e->message != "not the same type") throw JavaException(std::string(kCodeUnitInsertion), e->message);
    if (!same) throw JavaException(std::string(kCodeUnitInsertion), "Data conflict at address " + program::ghidra_address_string(at));
    return Data{at, static_cast<int>(unit->last.offset - unit->first.offset + 1)};
  }
  // listing.createData: the type resolved only once there's room for it. CodeManager's
  // addDataReferences looks into the type for its pointers, which a type made in the same step
  // doesn't let it do yet: a structure, union or array with pointers in it is resolved in a step
  // of its own first (where there's room), and the data made in the next.
  if (type->kind != Type::Kind::Builtin && has_pointers(*type)) {
    if (auto e = change([&]() -> Result<void> {
          auto t = resolve_in_step(*type);
          if (!t) return std::unexpected(t.error());
          return editor().check_data_room(at, *t, m, length);
        })) {
      throw JavaException(std::string(kCodeUnitInsertion), e->message);
    }
  }
  if (auto e = change([&]() -> Result<void> {
        auto t = resolve_in_step(*type);
        if (!t) return std::unexpected(t.error());
        return editor().create_data(at, *t, m, false, length);
      })) {
    throw JavaException(std::string(kCodeUnitInsertion), e->message);
  }
  const auto unit = m.defined_unit(at);
  if (!unit) throw Fatal{Error{Errc::Internal, "no data at " + program::ghidra_address_string(at) + " once made"}};
  return Data{at, static_cast<int>(unit->last.offset - unit->first.offset + 1)};
}

Data Flat::create_data(Address at, const TypePtr& type) { return create(at, type, std::nullopt); }

Data Flat::create_data_length(Address at, const TypePtr& type, int length) { return create(at, type, length); }

Data Flat::create_ascii_string(Address at) { return create_data(at, Type::builtin("TerminatedCString")); }

std::optional<Data> Flat::data_at(Address at) {
  const auto unit = model().defined_unit(at);
  if (!unit || unit->instruction || unit->first != at) return std::nullopt;
  return Data{at, static_cast<int>(unit->last.offset - unit->first.offset + 1)};
}

std::optional<std::string> Flat::string_value(Address at) {
  const auto& all = model().defined_data();
  const auto it = all.find(at);
  if (it == all.end()) return std::nullopt;
  const program::StringData s = program::string_data(program(), model().types(), model().data_settings(), it->second);
  if (!s.is_string || !s.value) return std::nullopt;
  std::string out;
  for (const char32_t c : *s.value) {
    if (c < 0x80) {
      out.push_back(static_cast<char>(c));
    } else if (c < 0x800) {
      out.push_back(static_cast<char>(0xc0 | (c >> 6)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    } else if (c < 0x10000) {
      out.push_back(static_cast<char>(0xe0 | (c >> 12)));
      out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    } else {
      out.push_back(static_cast<char>(0xf0 | (c >> 18)));
      out.push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
      out.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    }
  }
  return out;
}

void Flat::clear_listing(Address start, Address end) {
  if (start > end) return;
  must([&]() -> Result<void> { return editor().clear_code_units(start, end, false, model()); }, kIllegalArgument);
}

bool Flat::set_comment(Address a, edit::CommentKind kind, std::string text) {
  if (!model().memory().contains(a)) return false;
  const auto unit = model().defined_unit(a);
  Address at = a;
  if (unit) at = unit->instruction || unit->first == a ? unit->first : model().primitive_at(a).value_or(unit->first);
  std::erase(text, '\0');  // CommentUtils.sanitize
  auto now = editor().unit_comment(a, kind, model());
  if (!now) throw Fatal{now.error()};
  if (*now == text) return true;
  must([&]() -> Result<void> { return editor().set_comment(at, kind, text); }, kIllegalArgument);
  return true;
}

void Flat::set_comment_at(Address at, edit::CommentKind kind, std::optional<std::string> text) {
  must([&]() -> Result<void> { return editor().set_comment(at, kind, text); }, kIllegalArgument);
}

std::int64_t Flat::create_label(Address at, const std::string& name, bool primary, int source) {
  std::int64_t id = 0;
  must(
      [&]() -> Result<void> {
        auto made = editor().create_label(at, name, 0, source);
        if (!made) return std::unexpected(made.error());
        id = *made;
        return {};
      },
      kInvalidInput);
  if (primary) {
    // SetLabelPrimaryCmd, where the symbol isn't primary already.
    const program::Symbol* s = model().symbols().find(id);
    if (s == nullptr || !model().symbols().primary(*s)) {
      (void)change([&]() -> Result<void> {
        auto r = editor().set_label_primary(id);
        if (!r && r.error().code == Errc::NotFound) return {};
        return r;
      });
    }
  }
  return id;
}

void Flat::set_bookmark(Address at, std::string_view type, std::string_view category, std::string_view comment) {
  must([&]() -> Result<void> { return editor().set_bookmark(at, type, category, comment); }, kIllegalArgument);
}

void Flat::add_memory_reference(Address from, Address to, std::string_view type, int source, int op) {
  must([&]() -> Result<void> { return editor().add_memory_reference(from, to, editor().ref_type(type), source, op); }, kIllegalArgument);
}

std::optional<bool> Flat::child(const std::optional<std::string>& module, const std::string& name) {
  auto tree = editor().default_tree();
  if (!tree) throw Fatal{tree.error()};
  auto has = editor().tree_has_child(*tree, module, name);
  if (!has) throw Fatal{has.error()};
  if (!*has) return std::nullopt;
  auto group = editor().tree_group(*tree, name);
  if (!group) throw Fatal{group.error()};
  return group->has_value() && **group > 0;
}

void Flat::create_fragment(const std::optional<std::string>& module, const std::string& name, Address start, std::int64_t length) {
  // getFragment: the module's child of that name, taken as a fragment.
  const std::optional<bool> existing = child(module, name);
  if (existing && *existing) throw JavaException(std::string(kClassCast), "class ghidra.program.database.module.ModuleDB cannot be cast to class ghidra.program.model.listing.ProgramFragment");
  if (!existing) {
    // ProgramModule.createFragment: a name the tree has anywhere is a DuplicateNameException.
    must([&]() -> Result<void> { return editor().create_fragment_in(name, module); }, kDuplicateName);
  }
  // fragment.move(start, start.add(length - 1)): Memory.contains(min, max) checks the range first.
  const Address end = add(start, length - 1);
  if (end < start) {
    throw JavaException(std::string(kIllegalArgument), "Start address must be less than or equal to end address:  Start " +
                                                           program::ghidra_address_string(start) + "   end = " + program::ghidra_address_string(end));
  }
  if (auto e = change([&]() -> Result<void> { return editor().move_into_fragment(name, start, end); })) {
    throw JavaException(std::string(e->code == Errc::NotFound ? kNotFound : kIllegalArgument), e->message);
  }
}

void Flat::create_module(const std::string& name) {
  must([&]() -> Result<void> { return editor().create_tree_module(name, std::nullopt); }, kDuplicateName);
}

void Flat::remove_empty_fragments() {
  // Every tree, by name (Listing.getTreeNames), each root's children in order.
  auto fragments = program().tree_fragments();
  if (!fragments) throw Fatal{fragments.error()};
  std::vector<std::string> trees;
  for (const program::TreeFragment& f : *fragments) {
    if (std::ranges::find(trees, f.tree) == trees.end()) trees.push_back(f.tree);
  }
  for (const std::string& tree : trees) {
    if (canceled()) break;
    for (const program::TreeFragment& f : *fragments) {
      if (canceled()) break;
      if (f.tree != tree || !f.ranges.empty()) continue;
      const std::string fragment = f.path.substr(1);
      // Only the root's own children.
      auto id = editor().tree_named(tree);
      if (!id) throw Fatal{id.error()};
      auto has = editor().tree_has_child(*id, std::nullopt, fragment);
      if (!has) throw Fatal{has.error()};
      if (!*has) continue;
      must([&]() -> Result<void> { return editor().remove_tree_child(fragment, std::nullopt, tree); }, kNotEmpty);
    }
  }
}

// --- AbstractBinaryFormatAnalyzer ----------------------------------------------------------------

FormatAnalyzer::FormatAnalyzer(std::unique_ptr<Command> command)
    : Analyzer(std::string(command->name()), std::string(command->name()), AnalyzerType::Byte), command_(std::move(command)) {
  set_priority(priority::kFormat);
}

Result<bool> FormatAnalyzer::added(Manager& manager, const program::AddressSet&) {
  // command.applyTo: the worker scheduled with its changes left unanalyzed, which headless runs
  // at once; what it throws comes out of scheduleWorker as an InvocationTargetException, logged
  // with the status set, and false. The command's messages are copied in either way.
  Flat api(manager, name());
  const bool was = manager.set_ignore_changes(true);
  bool result = false;
  std::optional<Error> fatal;
  try {
    result = command_->callback(api);
  } catch (const JavaException& e) {
    manager.log("java.lang.reflect.InvocationTargetException\nCaused by: " + e.text() + "\n");
    result = false;
  } catch (const formats::IoError& e) {
    manager.log("java.lang.reflect.InvocationTargetException\nCaused by: " + io_exception(e).text() + "\n");
    result = false;
  } catch (const Fatal& f) {
    fatal = f.error;
  }
  (void)manager.set_ignore_changes(was);
  for (const std::string& m : command_->messages().messages()) manager.log(m);
  if (fatal) return std::unexpected(*fatal);
  return result;
}

namespace {

// --- CoffArchiveBinaryAnalysisCommand ------------------------------------------------------------

class CoffArchiveCommand final : public Command {
 public:
  [[nodiscard]] std::string_view name() const override { return "COFF Archive Header Annotation"; }

  /// canApply: "!<arch>\n" at the default space's 0, whatever loaded the program.
  [[nodiscard]] bool can_apply(const program::Program& p) const override {
    const program::AddressSpace* space = p.addresses().default_space();
    std::array<std::byte, 8> magic{};
    std::size_t got = 0;
    for (std::uint64_t i = 0; i < magic.size(); ++i) {
      const program::MemoryBlock* b = p.block_at(Address{space, i});
      if (b == nullptr || !b->initialized()) return false;
      std::array<std::byte, 1> one{};
      if (!p.read_block(*b, i - b->start.offset, one)) return false;
      magic[got++] = one[0];
    }
    return std::memcmp(magic.data(), "!<arch>\n", 8) == 0;
  }

  bool callback(Flat& api) override {
    const formats::ByteProvider provider = api.provider();
    if (!formats::coff::is_archive(provider)) return false;
    std::optional<formats::coff::ArchiveHeader> header;
    try {
      header = formats::coff::read_archive(provider);
    } catch (const formats::coff::ArchiveError& e) {
      throw JavaException("ghidra.app.util.bin.format.coff.CoffException", e.what());
    } catch (const formats::IoError& e) {
      throw io_exception(e);
    }
    if (!header) return false;
    markup_archive_header(api);
    markup_member_headers(api, *header);
    markup_linker(api, header->first_linker_member, false);
    markup_linker(api, header->second_linker_member, true);
    markup_long_names(api, *header);
    api.remove_empty_fragments();
    return true;
  }

 private:
  static void markup_archive_header(Flat& api) {
    auto t = Type::structure({}, "CoffArchiveHeader");
    t->add(dt::string(), "magic", {}, 8);
    const Data d = api.create_data(api.to_addr(0), t);
    api.create_fragment(std::nullopt, "ArchiveHeader", api.to_addr(0), t->length());
    (void)d;
  }

  static void markup_member_headers(Flat& api, const formats::coff::ArchiveHeader& header) {
    auto t = Type::structure({}, "CoffArchiveMemberHeader");
    for (const auto& [field, length] : std::initializer_list<std::pair<const char*, int>>{
             {"name", 16}, {"date", 12}, {"userID", 6}, {"groupID", 6}, {"mode", 8}, {"size", 10}, {"endOfHeader", 2}}) {
      t->add(dt::string(), field, {}, length);
    }
    for (const formats::coff::ArchiveMember& m : header.members) {
      if (api.canceled()) break;
      const Address start = api.to_addr(static_cast<std::int64_t>(m.header_offset));
      const Address end = Flat::add(start, t->length());
      api.create_data(start, t);
      api.create_fragment(std::nullopt, "ArchiveMemberHeader", start, t->length());
      if (!m.is_coff()) continue;
      const std::string name = api.program().profile().replace_invalid_symbol_chars(m.name);
      api.create_fragment(std::nullopt, name, end, static_cast<std::int64_t>(m.size));
      api.create_label(end, name, true, api.editor().user_source());
    }
  }

  static void markup_linker(Flat& api, const std::optional<formats::coff::LinkerMember>& member, bool second) {
    if (!member) return;
    std::shared_ptr<Type> t;
    if (!second) {
      t = Type::structure({}, "FirstLinkerMember_" + std::to_string(member->symbols));
      t->add(dt::dword(), "numberOfSymbols");
      t->add(Type::array(dt::dword(), member->symbols), "offsets");
    } else {
      t = Type::structure({}, "SecondLinkerMember_" + std::to_string(member->members) + "_" + std::to_string(member->symbols));
      t->add(dt::dword(), "numberOfMembers");
      t->add(Type::array(dt::dword(), member->members), "offsets");
      t->add(dt::dword(), "numberOfSymbols");
      t->add(Type::array(dt::word(), member->symbols), "indices");
    }
    for (std::size_t i = 0; i < member->string_lengths.size(); ++i) t->add(dt::string(), "string[" + std::to_string(i) + "]", {}, member->string_lengths[i]);
    const Address start = api.to_addr(static_cast<std::int64_t>(member->offset));
    api.create_data(start, t);
    api.create_fragment(std::nullopt, t->name, start, t->length());
  }

  static void markup_long_names(Flat& api, const formats::coff::ArchiveHeader& header) {
    if (!header.long_names) return;
    auto t = Type::structure({}, "LongNamesMember_" + std::to_string(header.long_name_lengths.size()));
    for (std::size_t i = 0; i < header.long_name_lengths.size(); ++i) t->add(dt::string(), "string[" + std::to_string(i) + "]", {}, header.long_name_lengths[i]);
    const Address start = api.to_addr(static_cast<std::int64_t>(*header.long_names));
    api.create_data(start, t);
    api.create_fragment(std::nullopt, t->name, start, t->length());
  }
};

// --- CoffBinaryAnalysisCommand -------------------------------------------------------------------

/// CoffSymbolAuxFactory's choice: the record's class, as toDataType names it, and its fields.
TypePtr coff_aux_type(const formats::coff::Symbol& symbol) {
  using namespace formats::coff;  // NOLINT(google-build-using-namespace): its constants
  const auto bytes = [](int n) { return Type::array(dt::byte(), n); };
  const auto make = [](const char* name, std::initializer_list<std::pair<const char*, TypePtr>> fields) {
    auto t = Type::structure({}, name);
    for (const auto& [field, type] : fields) t->add(type, field);
    return TypePtr(t);
  };
  const int sclass = symbol.sclass;
  const auto filename = [&]() { return make("CoffSymbolAuxFilename", {{"filename", bytes(14)}, {"unused", bytes(4)}}); };
  const auto function = [&]() {
    return make("CoffSymbolAuxFunction", {{"tagIndex", dt::dword()}, {"size", dt::dword()}, {"filePointerToLineNumber", dt::dword()}, {"nextEntryIndex", dt::dword()}, {"unused", bytes(2)}});
  };
  if (symbol.derived_type(1) == DT_NON && symbol.basic_type() == T_NULL) {
    if (sclass == C_FILE) return filename();
    if (sclass == C_STAT) {
      return make("CoffSymbolAuxSection", {{"sectionLength", dt::dword()}, {"relocationCount", dt::word()}, {"lineNumberCount", dt::word()}, {"unused", bytes(10)}});
    }
    if (sclass == C_STRTAG || sclass == C_UNTAG || sclass == C_ENTAG) {
      return make("CoffSymbolAuxTagName", {{"unused1", bytes(6)}, {"size", dt::word()}, {"unused2", bytes(4)}, {"nextEntryIndex", dt::dword()}, {"unused3", bytes(2)}});
    }
    if (sclass == C_EOS) return make("CoffSymbolAuxEndOfStruct", {{"tagIndex", dt::dword()}, {"unused1", bytes(2)}, {"size", dt::word()}, {"unused2", bytes(10)}});
    if (sclass == C_BLOCK) {
      return make("CoffSymbolAuxBeginningOfBlock",
                  {{"unused1", bytes(4)}, {"sourceLineNumber", dt::word()}, {"unused2", bytes(6)}, {"nextEntryIndex", dt::dword()}, {"unused3", bytes(2)}});
    }
    if (sclass == C_FCN) return function();
  }
  if (symbol.derived_type(1) == DT_FCN && (sclass == C_EXT || sclass == C_STAT)) return function();
  if (symbol.derived_type(1) == DT_ARY && (sclass == C_AUTO || sclass == C_STAT || sclass == C_MOS || sclass == C_MOU || sclass == C_TPDEF)) {
    return make("CoffSymbolAuxArray", {{"tagIndex", dt::dword()},
                                       {"lineNumber", dt::word()},
                                       {"arraySize", dt::word()},
                                       {"firstDimension", dt::word()},
                                       {"secondDimension", dt::word()},
                                       {"thirdDimension", dt::word()},
                                       {"fourthDimension", dt::word()},
                                       {"unused", bytes(2)}});
  }
  return make("CoffSymbolAuxDefault", {{"bytes", bytes(18)}});
}

class CoffAnalyzerCommand final : public Command {
 public:
  [[nodiscard]] std::string_view name() const override { return "COFF Header Annotation"; }

  /// canApply: a Raw Binary whose file header and section headers read.
  [[nodiscard]] bool can_apply(const program::Program& p) const override {
    if (executable_format(p) != kBinaryName) return false;
    try {
      const formats::ByteProvider provider = default_space_provider(p);
      formats::coff::FileHeader header(provider);
      header.parse_section_headers();
      return true;
    } catch (const std::bad_alloc&) {
      throw;
    } catch (const std::exception&) {
      return false;
    }
  }

  bool callback(Flat& api) override {
    const formats::ByteProvider provider = api.provider();
    std::optional<formats::coff::FileHeader> header;
    try {
      header.emplace(provider);
      header->parse();
    } catch (const formats::coff::CoffError&) {
      return false;  // CoffException
    } catch (const formats::IoError& e) {
      throw io_exception(e);
    }
    process_file_header(api, *header);
    process_optional_header(api, *header);
    process_section_headers(api, *header);
    process_symbols(api, *header);
    process_strings(api, *header);
    api.remove_empty_fragments();
    return true;
  }

 private:
  static TypePtr file_header_type(const formats::coff::FileHeader& h) {
    auto t = Type::structure({}, "CoffFileHeader");
    t->add(dt::word(), "f_magic").add(dt::word(), "f_nscns").add(dt::dword(), "f_timdat").add(dt::dword(), "f_symptr").add(dt::dword(), "f_nsyms");
    t->add(dt::word(), "f_opthdr").add(dt::word(), "f_flags");
    if (h.ti()) t->add(dt::word(), "f_target_id");
    return t;
  }

  static void process_file_header(Flat& api, const formats::coff::FileHeader& h) {
    const TypePtr t = file_header_type(h);
    api.create_data(api.to_addr(0), t);
    api.create_fragment(std::nullopt, t->name, api.to_addr(0), t->length());
  }

  /// AoutHeader.toDataType: StructConverterUtil's of AoutHeader's own fields, AoutHeaderMIPS's too.
  static void process_optional_header(Flat& api, const formats::coff::FileHeader& h) {
    if (h.opthdr == 0) return;
    auto t = Type::structure({}, "AoutHeader");
    t->add(dt::word(), "magic").add(dt::word(), "vstamp");
    for (const char* field : {"tsize", "dsize", "bsize", "entry", "text_start", "data_start"}) t->add(dt::dword(), field);
    const Address at = api.to_addr(h.size());
    api.create_data(at, t);
    api.create_fragment(std::nullopt, t->name, at, t->length());
  }

  static TypePtr section_type(const formats::coff::SectionHeader& s) {
    using Layout = formats::coff::SectionHeader::Layout;
    const char* names[] = {"CoffSectionHeader", "CoffSectionHeader1", "CoffSectionHeader2", "CoffSectionHeader3"};
    auto t = Type::structure({}, names[static_cast<int>(s.layout)]);
    t->add(Type::array(dt::ascii(), 8), "s_name");
    for (const char* field : {"s_paddr", "s_vaddr", "s_size", "s_scnptr", "s_relptr", "s_lnnoptr"}) t->add(dt::dword(), field);
    switch (s.layout) {
      case Layout::Base: t->add(dt::word(), "s_nreloc").add(dt::word(), "s_nlnno").add(dt::dword(), "s_flags"); break;
      case Layout::Ti1:
        t->add(dt::word(), "s_nreloc").add(dt::word(), "s_nlnno").add(dt::word(), "s_flags").add(dt::byte(), "s_reserved").add(dt::byte(), "s_page");
        break;
      case Layout::Ti2:
        t->add(dt::dword(), "s_nreloc").add(dt::dword(), "s_nlnno").add(dt::dword(), "s_flags").add(dt::word(), "s_reserved").add(dt::word(), "s_page");
        break;
      case Layout::I960: t->add(dt::word(), "s_nreloc").add(dt::word(), "s_nlnno").add(dt::dword(), "s_flags").add(dt::dword(), "s_align"); break;
    }
    return t;
  }

  /// CoffSectionHeader.getSize(language): s_size in bytes of the space its physical address is in
  /// (getAddress's: the data space for data, the code space else, the other one where it's too big).
  static std::int64_t section_size(Flat& api, const formats::coff::SectionHeader& s) {
    if (s.explicitly_byte_aligned()) return s.size;
    const program::AddressSpace* code = api.program().addresses().default_space();
    const program::AddressSpace* data = api.program().default_data_space();
    if (data == nullptr) data = code;
    const program::AddressSpace* space = s.data() ? data : code;
    const auto offset = static_cast<std::int64_t>(s.paddr);
    if (offset > static_cast<std::int64_t>(space->max_offset() / space->word_size)) space = s.data() ? code : data;
    const std::int64_t byte_offset = offset * static_cast<std::int64_t>(code->word_size);
    if (byte_offset < 0 || static_cast<std::uint64_t>(byte_offset) > space->max_offset()) {
      throw JavaException(std::string(kOutOfBounds), "Offset must be between 0x0 and 0x" + hex(space->max_offset()) + ", got 0x" + long_hex(byte_offset) + " instead!");
    }
    return static_cast<std::int64_t>(static_cast<std::int32_t>(static_cast<std::uint32_t>(s.size) * space->word_size));
  }

  static void process_section_headers(Flat& api, const formats::coff::FileHeader& h) {
    Address address = api.to_addr(h.size() + h.opthdr);
    for (const formats::coff::SectionHeader& s : h.sections) {
      if (api.canceled()) break;
      const TypePtr t = section_type(s);
      api.create_data(address, t);
      api.create_fragment(std::nullopt, t->name, address, t->length());
      api.set_comment(address, edit::CommentKind::Plate, s.name);
      address = Flat::add(address, t->length());
      process_relocations(api, h, s);
      process_line_numbers(api, s);
      const std::int64_t size = section_size(api, s);
      if (size == 0 || s.uninitialized_data()) continue;  // the file holds no bytes for it
      api.create_fragment(std::nullopt, s.name + "-Data", api.to_addr_int(s.scnptr), section_size(api, s));
    }
  }

  static void process_line_numbers(Flat& api, const formats::coff::SectionHeader& s) {
    if (s.nlnno == 0) return;
    const Address start = api.to_addr_int(s.lnnoptr);
    const std::int64_t length = static_cast<std::int32_t>(static_cast<std::uint32_t>(s.nlnno) * 6U);
    auto t = Type::structure({}, "CoffLineNumber");
    t->add(dt::dword(), "l_addr").add(dt::word(), "l_lnno");
    Address address = start;
    for (std::int32_t i = 0; i < s.nlnno; ++i) {
      if (api.canceled()) break;
      api.create_data(address, t);
      address = Flat::add(address, t->length());
    }
    api.create_fragment(std::nullopt, s.name + "-LineNumbers", start, length);
  }

  /// CoffRelocation.toDataType: r_exa for both TI magics, though only TI COFF 2 reads one; sizeof
  /// counts it for both too.
  static void process_relocations(Flat& api, const formats::coff::FileHeader& h, const formats::coff::SectionHeader& s) {
    if (s.nreloc == 0) return;
    const bool ti = h.magic == formats::coff::kTiCoff2 || h.magic == formats::coff::kTiCoff1;
    auto t = Type::structure({}, "CoffRelocation");
    t->add(dt::dword(), "r_vaddr").add(dt::dword(), "r_symndx");
    if (ti) t->add(dt::word(), "r_exa");
    t->add(dt::word(), "r_type");
    const int sizeof_reloc = ti ? 12 : 10;
    int relocation_size = 0;
    const Address start = api.to_addr_int(s.relptr);
    Address address = start;
    for (std::size_t i = 0; i < s.relocations.size(); ++i) {
      if (api.canceled()) break;
      relocation_size += sizeof_reloc;
      api.create_data(address, t);
      address = Flat::add(address, t->length());
    }
    api.create_fragment(std::nullopt, s.name + "-Relocations", start, relocation_size);
  }

  static void process_symbols(Flat& api, const formats::coff::FileHeader& h) {
    const Address start = api.to_addr_int(h.symptr);
    const std::int64_t length = static_cast<std::int32_t>(static_cast<std::uint32_t>(h.nsyms) * 18U);
    auto symbol_type = Type::structure({}, "CoffSymbol");
    symbol_type->add(Type::array(dt::ascii(), 8), "e_name").add(dt::dword(), "e_value").add(dt::word(), "e_scnum").add(dt::word(), "e_type");
    symbol_type->add(dt::byte(), "e_sclass").add(dt::byte(), "e_numaux");
    Address address = start;
    for (const formats::coff::Symbol& symbol : h.symbols) {
      if (api.canceled()) break;
      api.create_data(address, symbol_type);
      api.set_comment(address, edit::CommentKind::Plate, symbol.name);
      address = Flat::add(address, symbol_type->length());
      for (int i = 0; i < symbol.aux_count; ++i) {
        const TypePtr aux = coff_aux_type(symbol);
        api.create_data(address, aux);
        api.set_comment(address, edit::CommentKind::Plate, "Auxiliary for " + symbol.name);
        address = Flat::add(address, aux->length());
      }
    }
    api.create_fragment(std::nullopt, "Symbols", start, length);
  }

  static void process_strings(Flat& api, const formats::coff::FileHeader& h) {
    const std::int32_t table = static_cast<std::int32_t>(static_cast<std::uint32_t>(h.symptr) + static_cast<std::uint32_t>(h.nsyms) * 18U);
    const Address start = api.to_addr_int(table);
    Address address = start;
    api.create_data(address, dt::dword());
    api.create_label(address, "Number_of_strings", true, api.editor().user_source());
    address = Flat::add(address, 4);
    const std::optional<Address> max = api.max_address();
    while (max && address < *max) {
      if (api.canceled()) break;
      const Data d = api.create_data(address, dt::string());
      address = Flat::add(address, d.length);
    }
    api.create_fragment(std::nullopt, "Strings", start, Flat::subtract(address, start));
  }
};

// --- AppleSingleDoubleBinaryAnalysisCommand -----------------------------------------------------

class AppleSingleDoubleCommand final : public Command {
 public:
  [[nodiscard]] std::string_view name() const override { return "Apple Single/Double Header Annotation"; }

  /// canApply: the default space's int at 0, in the program's byte order, either magic; whatever
  /// loaded the program.
  [[nodiscard]] bool can_apply(const program::Program& p) const override {
    const program::AddressSpace* space = p.addresses().default_space();
    std::uint32_t v = 0;
    for (std::uint64_t i = 0; i < 4; ++i) {
      const program::MemoryBlock* b = p.block_at(Address{space, i});
      if (b == nullptr || !b->initialized()) return false;
      std::array<std::byte, 1> one{};
      if (!p.read_block(*b, i - b->start.offset, one)) return false;
      v |= std::uint32_t{static_cast<std::uint8_t>(one[0])} << (8 * (p.big_endian() ? 3 - i : i));
    }
    const auto magic = static_cast<std::int32_t>(v);
    return magic == formats::apple::kSingleMagic || magic == formats::apple::kDoubleMagic;
  }

  bool callback(Flat& api) override {
    namespace apple = formats::apple;
    const formats::ByteProvider provider = api.provider();
    apple::AppleSingleDouble header;
    try {
      header = apple::read_apple_single_double(provider);
    } catch (const apple::MacError&) {
      messages().append("Not a binary AppleSingleDouble program: AppleSingleDouble header not found.");
      return false;
    } catch (const apple::IndexError& e) {
      throw JavaException(e.java_class(), e.what());
    } catch (const formats::IoError& e) {
      throw io_exception(e);
    }
    Address address = api.to_addr(0);
    auto header_type = Type::structure({}, "AppleSingleDouble");
    header_type->add(dt::dword(), "magicNumber").add(dt::dword(), "versionNumber").add(Type::array(dt::byte(), 16), "filler").add(dt::word(), "numberOfEntries");
    api.create_data(address, header_type);
    api.set_comment(address, edit::CommentKind::Plate, header_type->name);
    api.create_fragment(std::nullopt, header_type->name, address, header_type->length());
    address = Flat::add(address, header_type->length());
    auto descriptor_type = Type::structure({}, "EntryDescriptor");
    descriptor_type->add(dt::dword(), "entryID").add(dt::dword(), "offset").add(dt::dword(), "length");
    for (const apple::EntryDescriptor& d : header.entries) {
      if (api.canceled()) break;
      api.create_data(address, descriptor_type);
      api.set_comment(address, edit::CommentKind::Plate, descriptor_type->name);
      api.create_fragment(std::nullopt, descriptor_type->name, address, descriptor_type->length());
      address = Flat::add(address, descriptor_type->length());
      api.create_fragment(std::nullopt, apple::entry_name(d.id), api.to_addr_int(d.offset), d.length);
      if (d.id == apple::kEntryResourceFork) markup(api, *d.resource, d);
    }
    api.remove_empty_fragments();
    return true;
  }

 private:
  /// createModule: the root's module of that name, made if there's none (DuplicateNameException's
  /// findGroup).
  static std::string module(Flat& api, const std::string& name) {
    try {
      api.create_module(name);
    } catch (const JavaException& e) {
      if (!e.is("ghidra.util.exception.DuplicateNameException")) throw;
      const std::optional<bool> found = api.child(std::nullopt, name);
      if (!found) throw JavaException("java.lang.NullPointerException", std::nullopt);  // findGroup's null, used
      if (!*found) throw JavaException(std::string(kClassCast), "class ghidra.program.database.module.FragmentDB cannot be cast to class ghidra.program.model.listing.ProgramModule");
    }
    return name;
  }

  static TypePtr resource_header_type() {
    auto t = Type::structure({}, "ResourceHeader");
    for (const char* field : {"resourceDataOffset", "resourceMapOffset", "resourceDataLength", "resourceMapLength"}) t->add(dt::dword(), field);
    return t;
  }

  static void markup(Flat& api, const formats::apple::ResourceHeader& header, const formats::apple::EntryDescriptor& descriptor) {
    const TypePtr header_type = resource_header_type();
    Address address = api.to_addr_int(descriptor.offset);
    api.create_data(address, header_type);
    api.set_comment(address, edit::CommentKind::Plate, header_type->name);
    api.create_fragment(std::nullopt, header_type->name, address, header_type->length());
    const Address data = api.to_addr_int(static_cast<std::int32_t>(static_cast<std::uint32_t>(header.data_offset) + static_cast<std::uint32_t>(descriptor.offset)));
    markup_resource_data(api, data, header.data_length);
    const formats::apple::ResourceMap& map = header.map;
    const Address map_address = markup_resource_map(api, header, descriptor);
    const std::string type_module = module(api, "ResourceType");
    // Java's + 2, which its own comment questions.
    Address type_address = Flat::add(map_address, map.type_list_offset + 2);
    for (const formats::apple::ResourceType& type : map.types) {
      if (api.canceled()) return;
      const int length = markup_resource_type(api, type, type_address, type_module);
      type_address = Flat::add(type_address, length);
      markup_reference_list(api, map, map_address, type, data);
      markup_cfm(api, type, data);
    }
    markup_name_list(api, map, map_address);
  }

  static void markup_resource_data(Flat& api, Address address, std::int32_t data_length) {
    const std::string data_module = module(api, "ResourceData");
    std::int32_t size = 0;
    int id = 0;
    while (size < data_length) {
      if (api.canceled()) return;
      api.create_data(address, dt::dword());
      api.set_comment(address, edit::CommentKind::Eol, "Data Length");
      const std::int32_t length = api.get_int(address);
      const auto with_count = static_cast<std::int32_t>(static_cast<std::uint32_t>(length) + 4U);
      api.create_fragment(data_module, std::to_string(id++), address, with_count);
      size = static_cast<std::int32_t>(static_cast<std::uint32_t>(size) + static_cast<std::uint32_t>(with_count));
      address = Flat::add(address, with_count);
    }
  }

  static Address markup_resource_map(Flat& api, const formats::apple::ResourceHeader& header, const formats::apple::EntryDescriptor& descriptor) {
    const Address address = api.to_addr_int(static_cast<std::int32_t>(static_cast<std::uint32_t>(descriptor.offset) + static_cast<std::uint32_t>(header.map_offset)));
    auto t = Type::structure({}, "ResourceMap");
    t->add(resource_header_type(), "copy").add(dt::dword(), "handleToNextResourceMap");
    for (const char* field : {"fileReferenceNumber", "resourceForkAttributes", "resourceTypeListOffset", "resourceNameListOffset", "numberOfTypes"}) t->add(dt::word(), field);
    api.create_data(address, t);
    api.set_comment(address, edit::CommentKind::Plate, t->name);
    api.create_fragment(std::nullopt, t->name, address, t->length());
    return address;
  }

  static int markup_resource_type(Flat& api, const formats::apple::ResourceType& type, Address at, const std::string& type_module) {
    auto t = Type::structure({}, "ResourceType");
    if (type.is_ascii()) {
      t->add(dt::string(), "type", {}, 4);
    } else {
      t->add(dt::dword(), "type");
    }
    t->add(dt::word(), "numberOfResources").add(dt::word(), "offsetToReferenceList");
    api.create_data(at, t);
    api.set_comment(at, edit::CommentKind::Plate, t->name + " - " + type.type_string());
    api.create_fragment(type_module, type.type_string(), at, t->length());
    return t->length();
  }

  static void markup_reference_list(Flat& api, const formats::apple::ResourceMap& map, Address map_address, const formats::apple::ResourceType& type, Address data) {
    const std::string list_module = module(api, "ResourceListEntry");
    int id = 0;
    Address entry_address = Flat::add(map_address, map.type_list_offset + type.offset_to_reference_list);
    auto t = Type::structure({}, "ReferenceListEntry");
    t->add(dt::word(), "id").add(dt::word(), "nameOffset").add(dt::byte(), "attributes").add(Type::builtin("uint3"), "dataOffset").add(dt::dword(), "handle");
    for (const formats::apple::ReferenceListEntry& entry : type.references) {
      if (api.canceled()) return;
      api.create_data(entry_address, t);
      // hack(): fragment names are unique in a tree, so a space keeps this one from the type's.
      api.create_fragment(list_module, type.type_string() + " ", entry_address, t->length());
      std::string name = std::to_string(id++);
      if (entry.name) name += " - " + *entry.name;
      api.set_comment(entry_address, edit::CommentKind::Plate, name);
      entry_address = Flat::add(entry_address, t->length());
      const Address data_address = Flat::add(data, entry.data_offset);
      api.set_comment(data_address, edit::CommentKind::Plate, type.type_string() + " - " + entry.name.value_or("null"));
    }
  }

  static void markup_cfm(Flat& api, const formats::apple::ResourceType& type, Address data) {
    if (type.type != formats::apple::kTypeCfrg) return;
    if (type.references.size() != 1) throw JavaException("ghidra.util.exception.AssertException", std::nullopt);
    Address address = Flat::add(data, static_cast<std::int32_t>(static_cast<std::uint32_t>(type.references.front().data_offset) + 4U));
    auto t = Type::structure({}, "CFragResource");
    for (const char* field : {"reservedA", "reservedB", "version", "reservedC", "reservedD", "reservedE", "reservedF", "memberCount"}) t->add(dt::dword(), field);
    api.create_data(address, t);
    api.set_comment(address, edit::CommentKind::Plate, t->name);
    api.create_fragment(std::nullopt, t->name, address, t->length());
    address = Flat::add(address, t->length());
    static const char* const kUsages[] = {"kImportLibraryCFrag", "kApplicationCFrag", "kDropInAdditionCFrag", "kStubLibraryCFrag", "kWeakStubLibraryCFrag"};
    static const char* const kWheres[] = {"kMemoryCFragLocator",        "kDataForkCFragLocator", "kResourceCFragLocator",
                                          "kNamedFragmentCFragLocator", "kCFBundleCFragLocator", "kCFBundlePreCFragLocator"};
    for (const formats::apple::CFragMember& member : type.cfrag->members) {
      auto m = Type::structure({}, "CFragResourceMember");
      m->add(dt::string(), "architecture", {}, 4).add(dt::word(), "reservedA").add(dt::byte(), "reservedB").add(dt::byte(), "updateLevel");
      m->add(dt::dword(), "currentVersion").add(dt::dword(), "oldDefVersion").add(dt::dword(), "usage", kUsages[member.usage]).add(dt::dword(), "where", kWheres[member.where]);
      m->add(dt::dword(), "offset").add(dt::dword(), "length").add(dt::byte(), "reservedC").add(dt::byte(), "reservedD");
      m->add(dt::dword(), "extensionCount").add(dt::dword(), "memberSize");
      m->add(Type::builtin("PascalString255"), "name", {}, static_cast<int>(member.name.size()) + 1);
      api.create_data(address, m);
      api.set_comment(address, edit::CommentKind::Plate,
                      "Name:   " + member.name + "\nOffset: 0x" + int_hex(member.offset) + "\nLength: 0x" + int_hex(member.length) + "\n");
      api.create_fragment(std::nullopt, m->name, address, member.member_size);
      address = Flat::add(address, member.member_size);
    }
  }

  static void markup_name_list(Flat& api, const formats::apple::ResourceMap& map, Address map_address) {
    Address name_address = Flat::add(map_address, map.name_list_offset);
    const std::optional<Address> max = api.max_address();
    while (max && name_address < *max) {
      if (api.canceled()) return;
      api.create_data(name_address, Type::builtin("PascalString255"));
      const std::optional<Data> data = api.data_at(name_address);
      if (!data) throw JavaException("java.lang.NullPointerException", std::nullopt);
      api.create_fragment(std::nullopt, "ResourceNameList", name_address, data->length);
      name_address = Flat::add(name_address, data->length);
    }
  }
};

}  // namespace

}  // namespace geryon::analysis::headers

namespace geryon::analysis {

void add_header_annotation_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  // AbstractBinaryFormatAnalyzer's subclasses, in the order ClassSearcher finds them.
  using headers::FormatAnalyzer;
  out.push_back(std::make_unique<FormatAnalyzer>(std::make_unique<headers::AppleSingleDoubleCommand>()));
  out.push_back(std::make_unique<FormatAnalyzer>(std::make_unique<headers::CoffAnalyzerCommand>()));
  out.push_back(std::make_unique<FormatAnalyzer>(std::make_unique<headers::CoffArchiveCommand>()));
  out.push_back(std::make_unique<FormatAnalyzer>(headers::make_elf_command()));
  out.push_back(std::make_unique<FormatAnalyzer>(headers::make_macho_command()));
  out.push_back(std::make_unique<FormatAnalyzer>(headers::make_pe_command()));
}

}  // namespace geryon::analysis
