#include "msvc/type_descriptor.hh"

#include <algorithm>
#include <array>

#include "geryon/demangle/microsoft.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::msvc {

namespace {

constexpr int kMaxStringLength = 16 * 1024;  // StringDataInstance.MAX_STRING_LENGTH
constexpr int kMinMatchingVftablePointers = 5;
constexpr std::string_view kClassPrefix = ".?A";
constexpr std::size_t kMaxSymbolName = 2000;  // SymbolUtilities.MAX_SYMBOL_NAME_LENGTH
constexpr int kNameOrdinal = 2;

/// Character.isWhitespace of an ASCII character.
bool java_whitespace(unsigned char c) { return c == ' ' || (c >= 9 && c <= 13) || (c >= 28 && c <= 31); }

/// A terminated string's bytes as US-ASCII decodes them: what isn't ASCII is U+FFFD.
std::string ascii(const std::vector<std::uint8_t>& bytes) {
  std::string out;
  for (std::uint8_t b : bytes) {
    if (b < 0x80) {
      out.push_back(static_cast<char>(b));
    } else {
      out += "\xEF\xBF\xBD";
    }
  }
  return out;
}

/// TerminatedStringDataType.getLength(buf, MAX_STRING_LENGTH): the bytes to the terminator and
/// it, or -1 where none's found in the memory that can be read.
int terminated_length(Context& ctx, Address a) {
  const std::vector<std::uint8_t> b = ctx.bytes(a, kMaxStringLength);
  const auto end = std::ranges::find(b, std::uint8_t{0});
  if (end == b.end()) return -1;
  return static_cast<int>(end - b.begin()) + 1;
}

/// DemangledObject.ensureNameLength.
std::string ensure_name_length(const std::string& name) {
  if (name.size() <= kMaxSymbolName) return name;
  return name.substr(0, kMaxSymbolName / 2) + "..." + name.substr(name.size() - 100);
}

/// TypeDescriptorModel.getDemangledDataType: a class or struct, none for anything else.
demangle::NodePtr demangled_data_type(Context& ctx, const std::string& mangled, Address at, bool underlying_options) {
  demangle::MicrosoftOptions options;  // createMangledContext's defaults, or DEFAULT_UNDERLYING_OUTPUT
  if (underlying_options) {
    options.use_encoded_anonymous_namespace = false;
    options.apply_udt_argument_type_tag = true;
  }
  options.architecture_size = ctx.program().addresses().default_space()->bits;
  options.interpret_as_function = ctx.model().function_at(at) != nullptr;  // FUNCTION_IF_EXISTS
  demangle::MicrosoftResult r;
  try {
    r = demangle::demangle_microsoft_type(mangled, options);
  } catch (const demangle::ParseError& e) {
    throw JavaError("java.lang.RuntimeException", e.what());
  }
  if (r.failed || r.node == nullptr) return nullptr;
  if (r.node->is_class || r.node->is_struct) return r.node;
  return nullptr;  // "Unprocessed TypeDescriptor", logged only
}

/// DemangledObject.createNamespace(program, type, global, false): each part of the type's name a
/// namespace, made if need be, as far as that goes.
std::int64_t create_namespace(Context& ctx, const demangle::NodePtr& type) {
  std::vector<std::string> names;
  for (const demangle::Node* n = type.get(); n != nullptr; n = n->ns.get()) names.insert(names.begin(), n->namespace_name());
  std::int64_t ns = 0;
  const program::SymbolTable& symbols = ctx.model().symbols();
  for (const std::string& raw : names) {
    try {
      ns = ctx.get_or_create_namespace(ns, ensure_name_length(raw), ctx.imported());
    } catch (const DuplicateName&) {
      break;  // "Failed to create namespace due to name conflict", logged only
    } catch (const InvalidInput&) {
      break;  // "Failed to create namespace", logged only
    }
    const int type_id = ctx.symbol_type(ns);
    if (type_id != symbols.class_type && type_id != symbols.namespace_type) break;  // "Bad namespace type", the namespace kept
  }
  return ns;
}

/// RttiUtil.findTypeInfoVftableLabel: a local variable called vftable, `vftable' or type_info in
/// the type_info namespace. Labels aren't local variables, so it's never there.
std::optional<Address> type_info_vftable_label(Context& ctx) {
  const std::int64_t ns = ctx.find_namespace(0, "type_info").value_or(0);
  const program::SymbolTable& symbols = ctx.model().symbols();
  for (const std::string_view name : {"vftable", "`vftable'", "type_info"}) {
    for (const program::Symbol& s : symbols.all()) {
      if (s.type == symbols.local_type && s.parent == ns && symbols.name(s) == name) return s.address;
    }
  }
  return std::nullopt;
}

/// ProgramMemoryUtil.locateString of the class prefix in the .data blocks, each name's vftable
/// pointer put to the vote (CommonRTTIMatchCounter) until it's settled.
std::optional<Address> locate_type_info_vftable(Context& ctx) {
  TypeInfoVote vote;
  for (const program::MemoryBlock& b : ctx.program().blocks()) {
    // getMemoryBlocksStartingWithName over the loaded and initialized memory.
    if (!b.initialized() || !b.start.space->is_loaded() || !b.name.starts_with(".data")) continue;
    // Memory.findBytes from each start to the block's end: a match may run on past it.
    const std::vector<std::uint8_t> bytes = ctx.bytes(b.start, static_cast<int>(std::min<std::uint64_t>(b.length + kClassPrefix.size() - 1, INT32_MAX)));
    std::uint64_t at = 0;
    while (at < b.length) {
      const auto it = std::search(bytes.begin() + static_cast<std::ptrdiff_t>(std::min<std::uint64_t>(at, bytes.size())), bytes.end(), kClassPrefix.begin(), kClassPrefix.end());
      if (it == bytes.end()) break;
      const auto offset = static_cast<std::uint64_t>(it - bytes.begin());
      if (offset >= b.length) break;
      const Address found{b.start.space, b.start.offset + offset};
      if (ctx.loaded_and_initialized(found)) {
        // The name follows the vftable pointer and the spare pointer.
        vote.accept(ctx.absolute_address(Context::subtract(found, 2 * ctx.pointer_size())));
        if (vote.settled()) return vote.winner();
      }
      at = offset + kClassPrefix.size();
    }
  }
  return vote.winner();
}

}  // namespace

void TypeInfoVote::accept(std::optional<Address> pointed_to) {
  if (!pointed_to || pointed_to->offset == 0) return;  // no address, or the zero one
  if (pointed_to != common_) {
    if (matching_ > 2) return;  // more than two agree already: an outlier
    matching_ = 0;
  }
  common_ = pointed_to;
  ++matching_;
  if (matching_ > kMinMatchingVftablePointers) settled_ = true;
}

std::optional<Address> type_info_vftable(Context& ctx) {
  if (const auto cached = ctx.cached_type_info_vftable()) return *cached;
  std::optional<Address> found;
  try {
    found = type_info_vftable_label(ctx);
    if (!found) found = locate_type_info_vftable(ctx);
  } catch (const AddressOutOfBounds& e) {
    throw JavaError("ghidra.program.model.address.AddressOutOfBoundsException", e.what());
  }
  ctx.cache_type_info_vftable(found);
  return found;
}

std::int64_t promote_to_class_namespace(Context& ctx, std::int64_t ns) {
  if (ctx.symbol_type(ns) == ctx.model().symbols().class_type) return ns;
  try {
    return ctx.convert_to_class(ns);
  } catch (const InvalidInput&) {
    return ns;  // "Unable to convert namespace to class", logged only
  }
}

// TypeDescriptorModel.

TypeDescriptorModel::TypeDescriptorModel(Context& ctx, Address address, ValidationOptions options)
    : DataTypeModel(ctx, 1, address, options), has_vf_pointer_(has_vf_pointer(ctx)) {}

bool TypeDescriptorModel::has_vf_pointer(Context& ctx) { return type_info_vftable(ctx).has_value(); }

DataTypePtr TypeDescriptorModel::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] { return build_data_type(ctx); });
}

DataTypePtr TypeDescriptorModel::build_data_type(Context& ctx) {
  const DataTypePtr s = ctx.packed_structure(std::string(kDataTypeName), ctx.is_64bit() ? 8 : 4);
  const DataTypePtr void_pointer = ctx.pointer(ctx.builtin("VoidDataType"));
  if (has_vf_pointer(ctx)) {
    ctx.add(s, void_pointer, "pVFTable", std::nullopt);
  } else {
    ctx.add(s, ctx.builtin("DWordDataType"), "hash", std::nullopt);
  }
  ctx.add(s, void_pointer, "spare", std::nullopt);
  // The name is a char array of no elements: the string itself follows the structure.
  ctx.add(s, ctx.array(ctx.builtin("CharDataType"), 0, -1), "name", std::nullopt);
  return ctx.matching(s);
}

DataTypePtr TypeDescriptorModel::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

int TypeDescriptorModel::data_type_length() {
  const int before_name = ctx_.length(data_type());
  int total = before_name;
  const int name_length = terminated_length(ctx_, Context::add(address(), before_name));
  if (name_length <= 0) return 0;
  total += name_length;
  const int align = alignment();
  if (const int mod = total % align; mod != 0) total += align - mod;
  return total;
}

int TypeDescriptorModel::alignment() {
  if (const DataTypePtr dt = data_type()) return ctx_.alignment(dt);
  return is_relative() ? 8 : 4;
}

void TypeDescriptorModel::check_data_type() {
  if (data_type_length() <= 0) throw InvalidDataType(name() + " @ " + Context::str(address()) + " can't determine a null terminated type name.");
}

void TypeDescriptorModel::validate_model_specific() {
  ctx_.check_bytes(address(), (is_64bit() ? 8 : 4) * 2);
  check_vf_table_pointer();
  check_spare_data();
  check_type_name();
}

void TypeDescriptorModel::check_vf_table_pointer() {
  try {
    const std::optional<Address> vftable = vf_table_address();
    if (!vftable || !ctx_.loaded_and_initialized(*vftable)) {
      throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't point to a vfTable address in a loaded and initialized memory block.");
    }
  } catch (const UndefinedValue& e) {
    throw InvalidDataType(e.what());
  }
}

void TypeDescriptorModel::check_spare_data() {
  try {
    const std::optional<Address> spare = spare_data_address();
    if (spare && spare->offset != 0 && !ctx_.loaded_and_initialized(*spare)) {
      throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't point to a spare data address in a loaded and initialized memory block.");
    }
  } catch (const AddressOutOfBounds&) {
    throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't have a valid reference to spare data.");
  }
}

void TypeDescriptorModel::check_type_name() {
  const std::string invalid_name = name() + " data type at " + Context::str(address()) + " doesn't have a valid type name.";
  const std::optional<std::string> type_name = do_get_type_name();
  if (!type_name || original_type_name_length_ == 0) throw InvalidDataType(invalid_name);
  const int unpadded = name_offset() + original_type_name_length_;
  const int pointer_size = default_pointer_size();
  const int mod = unpadded % pointer_size;
  const int padded = unpadded + (mod == 0 ? 0 : pointer_size - mod);
  try {
    ctx_.check_bytes(address(), padded);
  } catch (const InvalidDataType& e) {
    throw InvalidDataType(std::string(e.what()) + "\n" + name() + " data type at " + Context::str(address()) + " doesn't have valid alignment after the vftable name.");
  }
  // containsWhitespace: blanks and the control characters Java counts as white space.
  if (std::ranges::any_of(*type_name, [](char c) { return java_whitespace(static_cast<unsigned char>(c)); })) throw InvalidDataType(invalid_name);
}

std::optional<Address> TypeDescriptorModel::vf_table_address() {
  check_validity();
  if (!has_vf_pointer_) throw UndefinedValue("No vf table pointer is defined for this TypeDescriptor model.");
  const std::optional<Address> vftable = ctx_.component_address(data_type(), 0, address());
  return vftable && vftable->offset != 0 ? vftable : std::nullopt;
}

std::optional<Address> TypeDescriptorModel::spare_data_address() {
  check_validity();
  const std::optional<Address> spare = ctx_.component_address(data_type(), 1, address());
  return spare && spare->offset != 0 ? spare : std::nullopt;
}

std::string TypeDescriptorModel::type_name() {
  if (original_type_name_) return *original_type_name_;
  try {
    check_validity();
  } catch (const InvalidDataType&) {
    processed_name_ = true;  // an invalid model
    throw;
  }
  const std::optional<std::string> name_read = do_get_type_name();
  if (!name_read) throw InvalidDataType("Can't determine type name for " + name() + " data type at " + Context::str(address()) + ".");
  return *name_read;
}

std::optional<std::string> TypeDescriptorModel::do_get_type_name() {
  if (processed_name_) return original_type_name_;
  const std::optional<Address> name_address = component_address_of_type_name();
  if (!name_address) return std::nullopt;
  // TerminatedStringDataType.getValue(buf, NO_SETTINGS, 1): the string to its terminator, or a
  // byte where there's none; US-ASCII.
  std::vector<std::uint8_t> b = ctx_.bytes(*name_address, kMaxStringLength);
  if (const auto end = std::ranges::find(b, std::uint8_t{0}); end != b.end()) {
    b.erase(end, b.end());
  } else if (b.size() > 1) {
    b.resize(1);
  }
  if (!b.empty() || ctx_.bytes(*name_address, 1).size() == 1) {
    original_type_name_ = ascii(b);
    original_type_name_length_ = static_cast<int>(b.size());
    demangled_ = demangled_data_type(ctx_, *original_type_name_, *name_address, false);
    original_demangled_ = demangled_data_type(ctx_, *original_type_name_, *name_address, true);
  }
  processed_name_ = true;
  return original_type_name_;
}

bool TypeDescriptorModel::has_complex_type() {
  if (!processed_name_) {
    try {
      (void)type_name();
    } catch (const InvalidDataType&) {
      return false;
    }
  }
  return demangled_ != nullptr;
}

std::optional<std::string> TypeDescriptorModel::demangled_type_descriptor() {
  if (!has_complex_type()) return std::nullopt;
  return demangled_->original;
}

std::optional<std::string> TypeDescriptorModel::descriptor_name() {
  if (!has_complex_type()) return std::nullopt;
  return demangled_->name();
}

std::optional<std::string> TypeDescriptorModel::descriptor_type_namespace() {
  if (!has_complex_type()) return std::nullopt;
  return demangled_->namespace_string();
}

std::optional<std::string> TypeDescriptorModel::original_descriptor_type_namespace() {
  if (!has_complex_type()) return std::nullopt;
  if (original_demangled_ == nullptr) throw JavaError("java.lang.NullPointerException", "no original demangled type for " + Context::str(address()));
  return original_demangled_->namespace_string();
}

std::optional<Address> TypeDescriptorModel::component_address_of_type_name() {
  check_validity();
  const DataTypePtr dt = data_type();
  if (dt == nullptr) return std::nullopt;
  int offset = 0;
  for (const edit::DataType::Component& c : dt->components) {
    if (c.ordinal == kNameOrdinal) offset = c.offset;
  }
  try {
    return Context::add(address(), offset);
  } catch (const AddressOutOfBounds&) {
    return std::nullopt;
  }
}

std::optional<Address> TypeDescriptorModel::base_address(Context& ctx, Address name) {
  try {
    return Context::subtract(name, ctx.is_64bit() ? 16 : 8);
  } catch (const AddressOutOfBounds&) {
    return std::nullopt;
  }
}

void TypeDescriptorModel::validate(std::optional<Address> expected_vf_table) {
  DataTypeModel::validate();
  const std::optional<Address> vftable = vf_table_address();
  if (expected_vf_table && expected_vf_table != vftable) {
    throw InvalidDataType(name() + " data type at " + Context::str(address()) + " wouldn't have expected vfTable address of " + Context::str(*expected_vf_table) + ".");
  }
}

std::optional<std::int64_t> TypeDescriptorModel::descriptor_as_namespace() {
  if (namespace_ && !ctx_.deleted(*namespace_)) return namespace_;
  // Java asks hasComplexType() && demangledDataType == null here, which is never true; the
  // question still reads the name.
  (void)has_complex_type();
  std::int64_t ns = create_namespace(ctx_, demangled_);
  if (ns == 0) {
    // What doesn't demangle is named by its mangled name.
    try {
      if (!original_type_name_) throw InvalidInput("Symbol name can't be null");
      ns = ctx_.get_or_create_namespace(0, *original_type_name_, ctx_.imported());
    } catch (const DuplicateName&) {
      // made already by another RTTI command; the global namespace is kept
    } catch (const InvalidInput&) {
      namespace_.reset();  // "Failed to create namespace", logged only
      return std::nullopt;
    }
  }
  namespace_ = ns;
  return namespace_;
}

// CreateTypeDescriptorCommand.

CreateTypeDescriptorCommand::CreateTypeDescriptorCommand(Context& ctx, Address address, ValidationOptions validation, ApplyOptions apply)
    : CreateDataCommand(ctx, std::string(TypeDescriptorModel::kDataTypeName), address, 1, validation, apply) {}

CreateTypeDescriptorCommand::CreateTypeDescriptorCommand(Context& ctx, std::shared_ptr<TypeDescriptorModel> model, ApplyOptions apply)
    : CreateDataCommand(ctx, std::move(model), apply) {}

DataTypeModel& CreateTypeDescriptorCommand::create_model() {
  if (model_ == nullptr) model_ = std::make_shared<TypeDescriptorModel>(ctx_, data_address(), validation_);
  return *model_;
}

bool CreateTypeDescriptorCommand::create_data() {
  if (!CreateDataCommand::create_data()) return false;
  // The name's char array, sized to the end of the padding, right after the structure.
  const int struct_length = ctx_.length(model().data_type());
  const Address at = Context::add(model().address(), struct_length);
  const DataTypePtr chars = ctx_.array(ctx_.builtin("CharDataType"), model().data_type_length() - struct_length, 1);
  ctx_.create_data(at, ctx_.resolve(chars), clear_all());
  ctx_.set_comment(at, edit::CommentKind::Eol, "TypeDescriptor.name");
  return true;
}

void CreateTypeDescriptorCommand::create_markup() {
  ctx_.check_canceled();
  // What doesn't demangle is shown by its mangled name (a null one shows as "null").
  std::string demangled = model().demangled_type_descriptor().value_or(model().original_type_name().value_or("null"));
  ctx_.plate_comment_if_needed(demangled + " ", "RTTI Type Descriptor", "", data_address(), apply_);
  ctx_.check_canceled();
  std::optional<std::int64_t> ns = model().descriptor_as_namespace();
  if (!ns || *ns == 0) {
    // "Cannot get demangled namespace", logged only: the namespace is named by the descriptor.
    try {
      ns = ctx_.get_or_create_namespace(0, demangled, ctx_.imported());
    } catch (const DuplicateName&) {
      // made already by another RTTI command
    } catch (const InvalidInput&) {
      return;  // "Failed to create mangled namespace", logged only
    }
  }
  // PDB may have made it a class already; RTTI's classes and structs are all taken for classes.
  if (!ns) throw JavaError("java.lang.NullPointerException", "no namespace for " + Context::str(data_address()));
  ns = promote_to_class_namespace(ctx_, *ns);
  (void)ctx_.symbol_if_needed(ns, "RTTI Type Descriptor", data_address(), apply_);
}

}  // namespace geryon::analysis::msvc
