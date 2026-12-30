#include "msvc/eh.hh"

#include "geryon/edit/type_maker.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis::msvc {

namespace {

constexpr std::string_view kAssert = "ghidra.util.exception.AssertException";
constexpr int kMaxStateOrdinal = 1;
constexpr int kUnwindMapOrdinal = 2;
constexpr int kTryBlockCountOrdinal = 3;
constexpr int kTryBlockMapOrdinal = 4;
constexpr int kIpToStateCountOrdinal = 5;
constexpr int kIpToStateMapOrdinal = 6;

/// AbstractCreateDataTypeModel's constructor: a model needs an address.
Address required(std::optional<Address> address, std::string_view name) {
  if (!address) throw JavaError("java.lang.IllegalArgumentException", "Null isn't a valid address for creating a " + std::string(name) + " exception handling model.");
  return *address;
}

/// What "Shouldn't happen" says: a model that was valid isn't. Java's AssertException, which no
/// command catches.
[[noreturn]] void assert_valid(const InvalidDataType& e) { throw JavaError(std::string(kAssert), e.what()); }

/// The pack(4) structure "_s_" + name, its components added by `fill`, under a typedef of the
/// name, as the program or the windows_vs12 archive has it already (getMatchingDataType).
template <class Fill>
DataTypePtr matching_typedef(Context& ctx, std::string_view name, Fill fill) {
  const DataTypePtr s = ctx.packed_structure("_s_" + std::string(name), 4);
  fill(s);
  return ctx.matching(ctx.typedef_of(std::string(name), s));
}

}  // namespace

bool matches_func_info_magic(const std::uint8_t* b, bool big_endian) {
  // [\x20,\x21,\x22] and [\x19,\x39,...,\xf9]: the commas are in the classes.
  const auto low = [](std::uint8_t c) { return c == 0x20 || c == 0x21 || c == 0x22 || c == ','; };
  const auto high = [](std::uint8_t c) { return (c & 0x1f) == 0x19 || c == ','; };
  if (big_endian) return high(b[0]) && b[1] == 0x93 && b[2] == 0x05 && low(b[3]);
  return low(b[0]) && b[1] == 0x05 && b[2] == 0x93 && high(b[3]);
}

// EHFunctionInfoModel.

EHFunctionInfoModel::EHFunctionInfoModel(Context& ctx, Address address, ValidationOptions options) : DataTypeModel(ctx, 1, address, options) {
  // init: what the first int says, the magic number in its low 29 bits; nothing where it can't be
  // read.
  const std::optional<std::int32_t> field0 = ctx.read_int(address);
  if (!field0) return;
  const std::int32_t magic = *field0 & 0x1fffffff;
  if (magic == kMagicV1) version_ = 1;
  if (magic == kMagicV2) version_ = 2;
  if (magic == kMagicV3) version_ = 3;
  data_type_length_ = length_of(version_, is_relative(), default_pointer_size());
}

int EHFunctionInfoModel::length_of(int version, bool relative, int pointer_size) {
  // The int, unsigned int and image base offset are four bytes in a Windows data organization.
  constexpr int kInt = 4, kUint = 4, kIbo32 = 4;
  if (version < 1 || version > 3) return 0;
  // Version 1's structure, then what versions 2 and 3 add.
  const int size20 = relative ? kUint * 3 + kInt + kIbo32 * 4 : kUint * 3 + kInt + pointer_size * 3;
  const int additional21 = relative ? kIbo32 : pointer_size;
  const int additional22 = kInt;
  if (version == 1) return size20;
  if (version == 2) return size20 + additional21;
  return size20 + additional21 + additional22;
}

void EHFunctionInfoModel::check_data_type() {
  // Without a valid magic number the structure's size isn't known.
  if (!valid_magic()) throw InvalidDataType(name() + " @ " + Context::str(address()) + " doesn't have a valid magic number.");
}

DataTypePtr EHFunctionInfoModel::data_type() {
  if (data_type_ == nullptr && valid_magic()) {
    data_type_ = ctx_.type_once(std::string(kDataTypeName) + "." + std::to_string(version_), [&] { return build_data_type(ctx_, version_); });
  }
  return data_type_;
}

DataTypePtr EHFunctionInfoModel::build_data_type(Context& ctx, int version) {
  const bool relative = ctx.is_64bit();
  return matching_typedef(ctx, kDataTypeName, [&](const DataTypePtr& s) {
    const DataTypePtr uint = ctx.builtin("UnsignedIntegerDataType");
    const DataTypePtr ibo32 = ctx.builtin("IBO32DataType");
    // The magic number is the low 29 bits, the bbtFlags the high 3.
    ctx.add(s, uint, "magicNumber_and_bbtFlags", std::nullopt);
    // maxState's typedef is ehdata.h's, as it is, where every other __ehstate_t is the matching one.
    ctx.add(s, ctx.typedef_of("__ehstate_t", ctx.builtin("IntegerDataType"), {"ehdata.h"}), "maxState", std::nullopt);
    if (relative) {
      ctx.add(s, ibo32, "dispUnwindMap", std::nullopt);
    } else {
      ctx.add(s, ctx.pointer(EHUnwindModel::data_type_of(ctx)), "pUnwindMap", std::nullopt);
    }
    ctx.add(s, uint, "nTryBlocks", std::nullopt);
    if (relative) {
      ctx.add(s, ibo32, "dispTryBlockMap", std::nullopt);
    } else {
      ctx.add(s, ctx.pointer(EHTryBlockModel::data_type_of(ctx)), "pTryBlockMap", std::nullopt);
    }
    ctx.add(s, uint, "nIPMapEntries", std::nullopt);
    if (relative) {
      ctx.add(s, ibo32, "dispIPToStateMap", std::nullopt);
      ctx.add(s, ctx.builtin("IntegerDataType"), "dispUnwindHelp", std::nullopt);
    } else {
      ctx.add(s, ctx.pointer(ctx.builtin("VoidDataType")), "pIPToStateMap", std::nullopt);
    }
    if (version >= 2) {
      if (relative) {
        ctx.add(s, ibo32, "dispESTypeList", std::nullopt);
      } else {
        ctx.add(s, ctx.pointer(EHESTypeListModel::data_type_of(ctx)), "pESTypeList", std::nullopt);
      }
    }
    if (version == 3) ctx.add(s, ctx.builtin("IntegerDataType"), "EHFlags", std::nullopt);
  });
}

void EHFunctionInfoModel::validate_model_specific() {
  const std::string at = Context::str(address());
  if (!valid_magic()) throw InvalidDataType(name() + " data type must contain a valid magic number, but doesn't at " + at + ".");
  // At least one of the maps has entries.
  if (unwind_count() == 0 && try_block_count() == 0 && ip_to_state_count() == 0) throw InvalidDataType(name() + " data type doesn't have any map data.");
  if (!valid_map(unwind_count(), unwind_map_address())) throw InvalidDataType(name() + " data type at " + at + " doesn't have a valid unwind map.");
  if (!valid_map(try_block_count(), try_block_map_address())) throw InvalidDataType(name() + " data type at " + at + " doesn't have a valid try block map.");
  if (!valid_map(ip_to_state_count(), ip_to_state_map_address())) throw InvalidDataType(name() + " data type at " + at + " doesn't have a valid IP to state map.");
  if (version_ >= 2) {
    std::optional<Address> es;
    try {
      es = es_type_list_address();
    } catch (const UndefinedValue& e) {
      throw JavaError(std::string(kAssert), e.what());
    }
    if (es && !valid_map(1, es)) throw InvalidDataType(name() + " data type at " + at + " doesn't have a valid type list reference.");
  }
}

void EHFunctionInfoModel::validate_counts(int max_count) {
  check_validity();
  check_entry_count("unwind", unwind_count(), max_count);
  check_entry_count("try block", try_block_count(), max_count);
  check_entry_count("IP to state", ip_to_state_count(), max_count);
}

void EHFunctionInfoModel::validate_locations_in_same_block() {
  check_validity();
  const program::MemoryBlock* block = ctx_.block(address());
  validate_in_same_block(unwind_map_address(), "unwind map", block);
  validate_in_same_block(try_block_map_address(), "try block map", block);
  validate_in_same_block(ip_to_state_map_address(), "IP to state map", block);
  try {
    validate_in_same_block(es_type_list_address(), "ES type list", block);
  } catch (const UndefinedValue&) {
    // A version 1 FuncInfo has no ES type list.
  }
}

void EHFunctionInfoModel::validate_in_same_block(std::optional<Address> reference, const std::string& component, const program::MemoryBlock* block) {
  if (reference && ctx_.block(*reference) != block) {
    throw InvalidDataType(name() + " data type at " + Context::str(address()) + " has a " + component +
                          " component that refers to an address that is in a different memory block.");
  }
}

std::shared_ptr<EHUnwindModel> EHFunctionInfoModel::unwind_model() {
  check_validity();
  if (unwind_ == nullptr) unwind_ = std::make_shared<EHUnwindModel>(ctx_, unwind_count(), unwind_map_address(), validation_options());
  return unwind_;
}

int EHFunctionInfoModel::unwind_count() {
  check_validity();
  return ctx_.component_int(data_type(), kMaxStateOrdinal, address());
}

std::optional<Address> EHFunctionInfoModel::unwind_map_address() {
  check_validity();
  const std::optional<Address> map = ctx_.component_address(data_type(), kUnwindMapOrdinal, address());
  return adjusted_address(map, unwind_count());
}

Address EHFunctionInfoModel::component_address_of_unwind_map_address() {
  check_validity();
  return ctx_.component_location(data_type(), kUnwindMapOrdinal, address());
}

std::shared_ptr<EHTryBlockModel> EHFunctionInfoModel::try_block_model() {
  check_validity();
  if (try_block_ == nullptr) try_block_ = std::make_shared<EHTryBlockModel>(ctx_, try_block_count(), try_block_map_address(), validation_options());
  return try_block_;
}

int EHFunctionInfoModel::try_block_count() {
  check_validity();
  return ctx_.component_int(data_type(), kTryBlockCountOrdinal, address());
}

std::optional<Address> EHFunctionInfoModel::try_block_map_address() {
  check_validity();
  const std::optional<Address> map = ctx_.component_address(data_type(), kTryBlockMapOrdinal, address());
  return adjusted_address(map, try_block_count());
}

Address EHFunctionInfoModel::component_address_of_try_block_map_address() {
  check_validity();
  return ctx_.component_location(data_type(), kTryBlockMapOrdinal, address());
}

std::shared_ptr<EHIPToStateModel> EHFunctionInfoModel::ip_to_state_model() {
  check_validity();
  if (ip_to_state_ == nullptr) ip_to_state_ = std::make_shared<EHIPToStateModel>(ctx_, ip_to_state_count(), ip_to_state_map_address(), validation_options());
  return ip_to_state_;
}

int EHFunctionInfoModel::ip_to_state_count() {
  check_validity();
  return ctx_.component_int(data_type(), kIpToStateCountOrdinal, address());
}

std::optional<Address> EHFunctionInfoModel::ip_to_state_map_address() {
  check_validity();
  const std::optional<Address> map = ctx_.component_address(data_type(), kIpToStateMapOrdinal, address());
  return adjusted_address(map, ip_to_state_count());
}

Address EHFunctionInfoModel::component_address_of_ip_to_state_map_address() {
  check_validity();
  return ctx_.component_location(data_type(), kIpToStateMapOrdinal, address());
}

std::shared_ptr<EHESTypeListModel> EHFunctionInfoModel::es_type_list_model() {
  check_validity();
  if (es_type_list_ == nullptr) {
    const std::optional<Address> list = es_type_list_address();
    if (!list) throw UndefinedValue(name() + " at " + Context::str(address()) + " doesn't specify an " + std::string(EHESTypeListModel::kDataTypeName) + " address.");
    es_type_list_ = std::make_shared<EHESTypeListModel>(ctx_, *list, validation_options());
  }
  return es_type_list_;
}

std::optional<Address> EHFunctionInfoModel::es_type_list_address() {
  check_validity();
  if (version_ < 2) throw UndefinedValue("No ESTypeList address, since not a version 2 or 3 FuncInfo structure.");
  // The component is the one after dispUnwindHelp on 64 bits, after the IP to state map's on 32,
  // in whatever FuncInfo type was found for this one.
  const std::optional<Address> list = ctx_.component_address(data_type(), is_relative() ? 8 : 7, address());
  return adjusted_address(list, 0);
}

Address EHFunctionInfoModel::component_address_of_es_type_list_address() {
  check_validity();
  if (version_ < 2) throw UndefinedValue("No ESTypeList address, since not a version 2 or 3 FuncInfo structure.");
  return ctx_.component_location(data_type(), is_relative() ? 8 : 7, address());
}

// EHUnwindModel.

EHUnwindModel::EHUnwindModel(Context& ctx, int count, std::optional<Address> address, ValidationOptions options)
    : DataTypeModel(ctx, count, required(address, kDataTypeName), options) {}

DataTypePtr EHUnwindModel::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] {
    return matching_typedef(ctx, kDataTypeName, [&](const DataTypePtr& s) {
      ctx.add(s, ctx.eh_state_type(), "toState", std::nullopt);
      if (ctx.is_64bit()) {
        ctx.add(s, ctx.builtin("IBO32DataType"), "action", std::nullopt);
      } else {
        // A pointer to a function definition of no arguments that returns nothing.
        const DataTypePtr action = ctx.maker().function({"ehdata.h", "functions"}, "action");
        if (auto r = ctx.maker().set_return(*action, ctx.builtin("VoidDataType")); !r) throw EditFailure(r.error());
        ctx.add(s, ctx.pointer(action), "action", std::nullopt);
      }
    });
  });
}

DataTypePtr EHUnwindModel::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

void EHUnwindModel::validate_model_specific() {
  // Each entry's action is somewhere a function could be.
  for (int i = 0; i < count(); ++i) {
    const std::optional<Address> action = action_address(i);
    if (action && !ctx_.valid_for_function(*action)) {
      throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't refer to a valid location for an action.");
    }
  }
}

std::optional<Address> EHUnwindModel::action_address(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  return adjusted_address(ctx_.component_address(dt, 1, specific_address(ordinal, dt)), 0);
}

Address EHUnwindModel::component_address_of_action_address(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  return ctx_.component_location(dt, 1, specific_address(ordinal, dt));
}

// EHTryBlockModel.

EHTryBlockModel::EHTryBlockModel(Context& ctx, int count, std::optional<Address> address, ValidationOptions options)
    : DataTypeModel(ctx, count, required(address, kDataTypeName), options) {}

DataTypePtr EHTryBlockModel::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] {
    return matching_typedef(ctx, kDataTypeName, [&](const DataTypePtr& s) {
      const DataTypePtr state = ctx.eh_state_type();
      ctx.add(s, state, "tryLow", std::nullopt);
      ctx.add(s, state, "tryHigh", std::nullopt);
      ctx.add(s, state, "catchHigh", std::nullopt);
      ctx.add(s, ctx.builtin("IntegerDataType"), "nCatches", std::nullopt);
      if (ctx.is_64bit()) {
        ctx.add(s, ctx.builtin("IBO32DataType"), "dispHandlerArray", std::nullopt);
      } else {
        ctx.add(s, ctx.pointer(EHCatchHandlerModel::data_type_of(ctx)), "pHandlerArray", std::nullopt);
      }
    });
  });
}

DataTypePtr EHTryBlockModel::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

void EHTryBlockModel::validate_model_specific() {
  // Each try's catch handler map is there, if it has handlers.
  for (int i = 0; i < count(); ++i) {
    if (!valid_map(catch_handler_count(i), catch_handler_map_address(i))) {
      throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't have a valid catch handler map.");
    }
  }
}

std::shared_ptr<EHCatchHandlerModel> EHTryBlockModel::catch_handler_model(int ordinal) {
  check_validity();
  return std::make_shared<EHCatchHandlerModel>(ctx_, catch_handler_count(ordinal), catch_handler_map_address(ordinal), validation_options());
}

int EHTryBlockModel::catch_handler_count(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  return ctx_.component_int(dt, 3, specific_address(ordinal, dt));
}

std::optional<Address> EHTryBlockModel::catch_handler_map_address(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  const std::optional<Address> map = ctx_.component_address(dt, 4, specific_address(ordinal, dt));
  return adjusted_address(map, catch_handler_count(ordinal));
}

Address EHTryBlockModel::component_address_of_catch_handler_map_address(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  return ctx_.component_location(dt, 4, specific_address(ordinal, dt));
}

// EHCatchHandlerModel.

EHCatchHandlerModel::EHCatchHandlerModel(Context& ctx, int count, std::optional<Address> address, ValidationOptions options)
    : DataTypeModel(ctx, count, required(address, kDataTypeName), options) {}

DataTypePtr EHCatchHandlerModel::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] {
    return matching_typedef(ctx, kDataTypeName, [&](const DataTypePtr& s) {
      const bool relative = ctx.is_64bit();
      ctx.add(s, ctx.builtin("UnsignedIntegerDataType"), "adjectives", std::nullopt);
      if (relative) {
        ctx.add(s, ctx.builtin("IBO32DataType"), "dispType", std::nullopt);
        ctx.add(s, ctx.builtin("IntegerDataType"), "dispCatchObj", std::nullopt);
        ctx.add(s, ctx.builtin("IBO32DataType"), "dispOfHandler", std::nullopt);
        // Java's own note: not every 64-bit program has the frame's displacement, but it's put in all.
        ctx.add(s, ctx.builtin("DWordDataType"), "dispFrame", std::nullopt);
      } else {
        ctx.add(s, ctx.pointer(TypeDescriptorModel::data_type_of(ctx)), "pType", std::nullopt);
        ctx.add(s, ctx.typedef_of("ptrdiff_t", ctx.builtin("IntegerDataType"), {"crtdefs.h"}), "dispCatchObj", std::nullopt);
        ctx.add(s, ctx.pointer(ctx.builtin("VoidDataType")), "addressOfHandler", std::nullopt);
      }
    });
  });
}

DataTypePtr EHCatchHandlerModel::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

void EHCatchHandlerModel::validate_model_specific() {
  // Each entry's handler is somewhere a function could be, and its type descriptor is in memory.
  for (int i = 0; i < count(); ++i) {
    const std::string at = Context::str(address());
    const std::optional<Address> handler = catch_handler_address(i);
    if (!handler || !ctx_.valid_for_function(*handler)) {
      throw InvalidDataType(name() + " data type at " + at + " doesn't refer to a valid location for a catch handler for entry " + std::to_string(i) + ".");
    }
    const std::optional<Address> descriptor = type_descriptor_address(i);
    if (descriptor && !ctx_.loaded_and_initialized(*descriptor)) {
      throw InvalidDataType(name() + " data type at " + at + " doesn't refer to a valid location for the type descriptor for entry " + std::to_string(i) + ".");
    }
  }
}

std::shared_ptr<TypeDescriptorModel> EHCatchHandlerModel::type_descriptor_model(int ordinal) {
  check_validity(ordinal);
  const std::optional<Address> descriptor = type_descriptor_address(ordinal);
  if (!descriptor) return nullptr;
  return std::make_shared<TypeDescriptorModel>(ctx_, *descriptor, validation_options());
}

std::optional<Address> EHCatchHandlerModel::type_descriptor_address(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  return adjusted_address(ctx_.component_address(dt, 1, specific_address(ordinal, dt)), 0);
}

Address EHCatchHandlerModel::component_address_of_type_descriptor_address(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  return ctx_.component_location(dt, 1, specific_address(ordinal, dt));
}

std::optional<Address> EHCatchHandlerModel::catch_handler_address(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  return adjusted_address(ctx_.component_address(dt, 3, specific_address(ordinal, dt)), 0);
}

Address EHCatchHandlerModel::component_address_of_catch_handler_address(int ordinal) {
  check_validity(ordinal);
  const DataTypePtr dt = data_type();
  return ctx_.component_location(dt, 3, specific_address(ordinal, dt));
}

CatchHandlerTypeModifier EHCatchHandlerModel::modifiers(int ordinal) {
  check_validity(ordinal);
  // The adjectives of the structure under the typedef, read where that entry is.
  const DataTypePtr s = edit::TypeMaker::typedef_base(data_type());
  if (s == nullptr || s->kind != edit::DataType::Kind::Structure) {
    throw JavaError("java.lang.ClassCastException", "the HandlerType at " + Context::str(address()) + " isn't a structure");
  }
  int offset = 0;
  for (const edit::DataType::Component& c : s->components) {
    if (c.ordinal == 0) offset = c.offset;
  }
  const std::optional<std::int32_t> modifiers = ctx_.read_int(Context::add(specific_address(ordinal, s), offset));
  if (!modifiers) throw JavaError(std::string(kAssert), "can't read the adjectives at " + Context::str(specific_address(ordinal, s)));
  return CatchHandlerTypeModifier(*modifiers);
}

std::string EHCatchHandlerModel::catch_handler_name(int ordinal) {
  // Java names it for the type it catches only once that can be demangled; for now "Catch", or
  // "Catch_All" for a catch (...).
  std::string out = "Catch";
  const DataTypePtr s = edit::TypeMaker::typedef_base(data_type());
  if (s == nullptr || s->kind != edit::DataType::Kind::Structure) return out;
  if (modifiers(ordinal).is_all_catch()) out += "_All";
  return out;
}

// EHIPToStateModel.

EHIPToStateModel::EHIPToStateModel(Context& ctx, int count, std::optional<Address> address, ValidationOptions options)
    : DataTypeModel(ctx, count, required(address, kDataTypeName), options) {}

DataTypePtr EHIPToStateModel::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] {
    return matching_typedef(ctx, kDataTypeName, [&](const DataTypePtr& s) {
      if (ctx.is_64bit()) {
        ctx.add(s, ctx.builtin("IBO32DataType"), "Ip", std::nullopt);
      } else {
        const DataTypePtr dword = ctx.typedef_of("DWORD", ctx.builtin("UnsignedLongDataType"), {"WinDef.h"});
        ctx.add(s, ctx.typedef_of("ULONG", dword, {"wtypes.h"}), "Ip", std::nullopt);
      }
      ctx.add(s, ctx.eh_state_type(), "state", std::nullopt);
    });
  });
}

DataTypePtr EHIPToStateModel::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

void EHIPToStateModel::validate_model_specific() {
  // Each entry's IP is in memory where it's an address (64-bit); a ULONG (32-bit) isn't checked.
  for (int i = 0; i < count(); ++i) {
    check_validity(i);
    const DataTypePtr dt = data_type();
    const Address entry = specific_address(i, dt);
    if (!is_relative()) {
      (void)ctx_.component_scalar(dt, 0, entry);
      continue;
    }
    const std::optional<Address> ip = adjusted_address(ctx_.component_address(dt, 0, entry), 0);
    if (ip && !ctx_.loaded_and_initialized(*ip)) {
      throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't refer to a valid location for the IP.");
    }
  }
}

// EHESTypeListModel.

EHESTypeListModel::EHESTypeListModel(Context& ctx, Address address, ValidationOptions options) : DataTypeModel(ctx, 1, address, options) {}

DataTypePtr EHESTypeListModel::data_type_of(Context& ctx) {
  return ctx.type_once(std::string(kDataTypeName), [&] {
    return matching_typedef(ctx, kDataTypeName, [&](const DataTypePtr& s) {
      ctx.add(s, ctx.builtin("IntegerDataType"), "nCount", std::nullopt);
      if (ctx.is_64bit()) {
        ctx.add(s, ctx.builtin("IBO32DataType"), "dispTypeArray", std::nullopt);
      } else {
        ctx.add(s, ctx.pointer(EHCatchHandlerModel::data_type_of(ctx)), "pTypeArray", std::nullopt);
      }
    });
  });
}

DataTypePtr EHESTypeListModel::data_type() {
  if (data_type_ == nullptr) data_type_ = data_type_of(ctx_);
  return data_type_;
}

void EHESTypeListModel::validate_model_specific() {
  const int handlers = handler_type_count();
  const std::optional<Address> map = handler_type_map_address();
  // The list has handlers, and somewhere they are.
  if (handlers == 0 || !map || (is_relative() && image_base_ == *map)) throw InvalidDataType(name() + " data type doesn't have any map data.");
  if (!valid_map(handler_type_count(), handler_type_map_address())) {
    throw InvalidDataType(name() + " data type at " + Context::str(address()) + " doesn't have a valid handler type map.");
  }
}

std::shared_ptr<EHCatchHandlerModel> EHESTypeListModel::catch_handler_model() {
  check_validity();
  return std::make_shared<EHCatchHandlerModel>(ctx_, handler_type_count(), handler_type_map_address(), validation_options());
}

int EHESTypeListModel::handler_type_count() {
  check_validity();
  return ctx_.component_int(data_type(), 0, address());
}

std::optional<Address> EHESTypeListModel::handler_type_map_address() {
  check_validity();
  const std::optional<Address> map = ctx_.component_address(data_type(), 1, address());
  return adjusted_address(map, handler_type_count());
}

Address EHESTypeListModel::component_address_of_handler_type_map_address() {
  check_validity();
  return ctx_.component_location(data_type(), 1, address());
}

// CreateEHFuncInfoCommand.

DataTypeModel& CreateEHFuncInfoCommand::create_model() {
  if (model_ == nullptr) model_ = std::make_shared<EHFunctionInfoModel>(ctx_, data_address(), validation_);
  return *model_;
}

bool CreateEHFuncInfoCommand::create_associated_data() {
  // The model's valid, or this wouldn't be called. Each table is made whether or not the one
  // before it was.
  const bool unwind = unwind_map_entries();
  const bool try_block = try_block_map_entries();
  const bool ip_to_state = ip_to_state_map_entries();
  const bool type_list = es_type_list_entries();
  return unwind && try_block && ip_to_state && type_list;
}

bool CreateEHFuncInfoCommand::unwind_map_entries() {
  ctx_.check_canceled();
  Address component;
  std::optional<Address> map;
  int count = 0;
  std::shared_ptr<EHUnwindModel> unwind;
  try {
    component = model().component_address_of_unwind_map_address();
    map = model().unwind_map_address();
    count = model().unwind_count();
    if (!map || count == 0) return true;  // no unwind map
    unwind = model().unwind_model();
  } catch (const InvalidDataType& e) {
    assert_valid(e);
  }
  try {
    unwind->validate();
  } catch (const InvalidDataType& e) {
    error(unwind->name(), *map, component, e.what());
    return false;
  }
  return CreateEHUnwindMapCommand(ctx_, unwind, apply_).apply();
}

bool CreateEHFuncInfoCommand::try_block_map_entries() {
  ctx_.check_canceled();
  Address component;
  std::optional<Address> map;
  int count = 0;
  std::shared_ptr<EHTryBlockModel> try_block;
  try {
    component = model().component_address_of_try_block_map_address();
    map = model().try_block_map_address();
    count = model().try_block_count();
    if (!map || count == 0) return true;  // no try block map
    try_block = model().try_block_model();
  } catch (const InvalidDataType& e) {
    assert_valid(e);
  }
  try {
    try_block->validate();
  } catch (const InvalidDataType& e) {
    error(try_block->name(), *map, component, e.what());
    return false;
  }
  return CreateEHTryBlockMapCommand(ctx_, try_block, apply_).apply();
}

bool CreateEHFuncInfoCommand::ip_to_state_map_entries() {
  ctx_.check_canceled();
  Address component;
  std::optional<Address> map;
  int count = 0;
  std::shared_ptr<EHIPToStateModel> ip_to_state;
  try {
    component = model().component_address_of_ip_to_state_map_address();
    map = model().ip_to_state_map_address();
    count = model().ip_to_state_count();
    if (!map || count == 0) return true;  // no IP to state map
    ip_to_state = model().ip_to_state_model();
  } catch (const InvalidDataType& e) {
    assert_valid(e);
  }
  try {
    ip_to_state->validate();
  } catch (const InvalidDataType& e) {
    error(ip_to_state->name(), *map, component, e.what());
    return false;
  }
  return CreateEHIPToStateMapCommand(ctx_, ip_to_state, apply_).apply();
}

bool CreateEHFuncInfoCommand::es_type_list_entries() {
  ctx_.check_canceled();
  Address component;
  std::optional<Address> list;
  std::shared_ptr<EHESTypeListModel> type_list;
  try {
    component = model().component_address_of_es_type_list_address();
    list = model().es_type_list_address();
    type_list = model().es_type_list_model();
  } catch (const UndefinedValue&) {
    return true;  // a version 1 FuncInfo, or one without a list
  } catch (const InvalidDataType& e) {
    assert_valid(e);
  }
  if (!list) return true;
  try {
    type_list->validate();
  } catch (const InvalidDataType& e) {
    error(type_list->name(), *list, component, e.what());
    return false;
  }
  return CreateEHESTypeListCommand(ctx_, type_list, apply_).apply();
}

// CreateEHUnwindMapCommand.

bool CreateEHUnwindMapCommand::create_associated_data() {
  // createActionRefsAndSymbols: each action labeled Unwind@ its address, and made a function.
  bool result = true;
  for (int i = 0; i < count_; ++i) {
    ctx_.check_canceled();
    Address component;
    std::optional<Address> action;
    try {
      component = model().component_address_of_action_address(i);
      action = model().action_address(i);
    } catch (const InvalidDataType& e) {
      assert_valid(e);
    }
    if (!action) continue;
    if (apply_.create_label) {
      try {
        if (!ctx_.address_symbol_if_needed("Unwind", *action)) result = false;
      } catch (const InvalidInput& e) {
        const std::string message = "Couldn't create name for unwind action at " + Context::str(*action) + ".";
        error(component, message + " " + e.what());
        result = false;
      }
    }
    if (apply_.create_function && !ctx_.function_if_needed(*action)) result = false;
  }
  return result;
}

// CreateEHTryBlockMapCommand.

bool CreateEHTryBlockMapCommand::create_associated_data() {
  // createCatchHandlerMapEntries: each try's catch handlers, whatever became of the one before.
  bool result = true;
  for (int i = 0; i < count_; ++i) {
    ctx_.check_canceled();
    Address component;
    std::optional<Address> map;
    int count = 0;
    std::shared_ptr<EHCatchHandlerModel> handlers;
    try {
      component = model().component_address_of_catch_handler_map_address(i);
      map = model().catch_handler_map_address(i);
      count = model().catch_handler_count(i);
      if (!map || count == 0) continue;  // no catch handlers
      handlers = model().catch_handler_model(i);
    } catch (const InvalidDataType& e) {
      assert_valid(e);
    }
    try {
      handlers->validate();
    } catch (const InvalidDataType& e) {
      error(handlers->name(), *map, component, e.what());
      result = false;
      continue;
    }
    ctx_.check_canceled();
    const bool made = CreateEHCatchHandlerMapCommand(ctx_, handlers, apply_).apply();
    result = result && made;
  }
  return result;
}

// CreateEHCatchHandlerMapCommand.

void CreateEHCatchHandlerMapCommand::create_markup() {
  // createHandlerRefsAndSymbols: each handler labeled Catch@ (Catch_All@) its address, and made a
  // function. What it returns isn't used.
  for (int i = 0; i < count_; ++i) {
    ctx_.check_canceled();
    Address component;
    std::optional<Address> handler;
    try {
      component = model().component_address_of_catch_handler_address(i);
      handler = model().catch_handler_address(i);
    } catch (const InvalidDataType& e) {
      assert_valid(e);
    }
    if (!handler) continue;
    if (apply_.create_label) {
      try {
        (void)ctx_.address_symbol_if_needed(model().catch_handler_name(i), *handler);
      } catch (const InvalidDataType& e) {
        error(component, "Couldn't create name for catch handler at " + Context::str(*handler) + ". " + e.what());
      } catch (const InvalidInput& e) {
        error(component, "Couldn't create name for catch handler at " + Context::str(*handler) + ". " + e.what());
      }
    }
    if (apply_.create_function) (void)ctx_.function_if_needed(*handler);
  }
}

bool CreateEHCatchHandlerMapCommand::create_associated_data() {
  // createTypeDescriptors: the type descriptor each handler catches, where it has one.
  bool result = true;
  for (int i = 0; i < count_; ++i) {
    ctx_.check_canceled();
    Address component;
    std::optional<Address> descriptor;
    std::shared_ptr<TypeDescriptorModel> rtti0;
    try {
      component = model().component_address_of_type_descriptor_address(i);
      descriptor = model().type_descriptor_address(i);
      if (!descriptor) continue;  // catch (...)
      rtti0 = model().type_descriptor_model(i);
    } catch (const InvalidDataType& e) {
      assert_valid(e);
    }
    try {
      rtti0->validate();
    } catch (const InvalidDataType& e) {
      error(rtti0->name(), rtti0->address(), component, e.what());
      result = false;
      continue;
    }
    if (rtti0->count() == 0) continue;
    const bool made = CreateTypeDescriptorCommand(ctx_, rtti0, apply_).apply();
    result = result && made;
  }
  return result;
}

// CreateEHESTypeListCommand.

bool CreateEHESTypeListCommand::create_associated_data() {
  // createCatchHandlerMapEntries: the handlers the list holds.
  Address component;
  std::optional<Address> map;
  int count = 0;
  std::shared_ptr<EHCatchHandlerModel> handlers;
  try {
    component = model().component_address_of_handler_type_map_address();
    map = model().handler_type_map_address();
    count = model().handler_type_count();
    if (!map || count == 0) return true;  // no handlers
    ctx_.check_canceled();
    handlers = model().catch_handler_model();
  } catch (const InvalidDataType& e) {
    assert_valid(e);
  }
  try {
    handlers->validate();
  } catch (const InvalidDataType& e) {
    error(handlers->name(), *map, component, e.what());
    return false;
  }
  ctx_.check_canceled();
  return CreateEHCatchHandlerMapCommand(ctx_, handlers, apply_).apply();
}

}  // namespace geryon::analysis::msvc
