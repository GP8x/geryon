#include "msvc/data_model.hh"

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis::msvc {

namespace {

constexpr std::string_view kPeFormat = "Portable Executable (PE)";

}  // namespace

DataTypeModel::DataTypeModel(Context& ctx, int count, Address address, ValidationOptions options)
    : ctx_(ctx), image_base_(ctx.image_base()), count_(count), address_(address), options_(options) {
  // init: what's known of the address when the model's made.
  is_64bit_ = ctx.is_64bit();
  pointer_size_ = ctx.pointer_size();
  const program::MemoryBlock* block = ctx.block(address);
  valid_address_ = block != nullptr;
  initialized_ = block != nullptr && block->initialized();
  executable_ = block != nullptr && (block->flags & program::MemoryBlock::Execute) != 0;
  loaded_and_initialized_ = ctx.loaded_and_initialized(address);
}

bool DataTypeModel::is_windows() {
  const program::Program& p = ctx_.program();
  const std::string& spec = p.compiler_spec_id();
  const std::string compiler = p.option("Program Information", "Compiler").value_or("unknown");
  return (spec == "windows" || spec == "clangwindows") && p.option("Program Information", "Executable Format").value_or("") == kPeFormat &&
         (compiler == "visualstudio:unknown" || compiler == "clang:unknown");
}

int DataTypeModel::alignment() {
  const DataTypePtr dt = data_type();
  if (dt != nullptr) return ctx_.alignment(dt);
  return 4;
}

bool DataTypeModel::fits_in_single_block() {
  const int length = data_type_length();
  if (length < 0) return false;
  // dataTypeLength * count is an int product before it's widened.
  const auto total = static_cast<std::int64_t>(static_cast<std::int32_t>(static_cast<std::uint32_t>(length) * static_cast<std::uint32_t>(count_)));
  try {
    const Address end = Context::add(address_, total - 1);
    const program::MemoryBlock* start = ctx_.block(address_);
    return start != nullptr && ctx_.block(end) == start;
  } catch (const AddressOutOfBounds&) {
    return false;
  }
}

void DataTypeModel::validate() {
  if (validated_) {
    if (failure_) throw InvalidDataType(*failure_);
    return;  // known to be valid
  }
  try {
    validated_ = true;
    valid_ = true;
    do_validate();
    validate_model_specific();
  } catch (const InvalidDataType& e) {
    valid_ = false;
    failure_ = e.what();
    throw;
  }
}

void DataTypeModel::do_validate() {
  const std::string at = Context::str(address_);
  if (!is_windows()) throw InvalidDataType(name() + " data type model is only valid for Visual Studio windows PE.");
  if (!valid_address_) throw InvalidDataType(name() + " data type isn't at a valid address " + at + ".");
  if (!loaded_and_initialized_) throw InvalidDataType(name() + " data type isn't on a loaded and initialized address " + at + ".");
  check_data_type();
  if (!fits_in_single_block()) throw InvalidDataType(name() + " data type doesn't fit in a single memory block when placed at " + at + ".");
  const int align = alignment();
  if (align == 0) throw JavaError("java.lang.ArithmeticException", "/ by zero");
  if (address_.offset % static_cast<std::uint64_t>(align) != 0) throw InvalidDataType(name() + " data type is not properly aligned at " + at + ".");
  const int length = data_type_length();
  const auto bytes = static_cast<std::int64_t>(static_cast<std::int32_t>(static_cast<std::uint32_t>(length) * static_cast<std::uint32_t>(count_)));
  if (bytes <= 0) throw InvalidDataType("Cannot determine length for " + name() + " data type at " + at + ".");
  const Address end = Context::add(address_, bytes - 1);
  if (!options_.ignore_instructions && ctx_.instruction_in(address_, end)) {
    throw InvalidDataType("Instructions are in the way of " + std::to_string(count_) + " " + name() + " data type(s) at " + at + ".");
  }
  if (!options_.ignore_defined_data && ctx_.defined_data_in(address_, end)) {
    throw InvalidDataType("Defined data is in the way of " + std::to_string(count_) + " " + name() + " data type(s) at " + at + ".");
  }
}

bool DataTypeModel::valid() {
  if (!validated_) {
    try {
      validate();
    } catch (const InvalidDataType&) {
      return false;
    }
  }
  return valid_;
}

void DataTypeModel::check_validity() {
  if (!valid()) {
    // Program.toString is its name and its class's simple name, the dot kept.
    throw InvalidDataType(name() + " data type isn't valid at " + Context::str(address_) + " in " + ctx_.program().name() + " - .ProgramDB.");
  }
}

void DataTypeModel::check_validity(int ordinal) {
  check_validity();
  if (ordinal < 0 || ordinal >= count_) {
    throw JavaError("java.lang.IllegalArgumentException", std::to_string(ordinal) + " is not a valid ordinal for " + name() + " data type at " + Context::str(address_) +
                                                             " in " + ctx_.program().name() + " - .ProgramDB.");
  }
}

Address DataTypeModel::specific_address(int ordinal, const DataTypePtr& type) {
  const auto offset = static_cast<std::int32_t>(static_cast<std::uint32_t>(ctx_.length(type)) * static_cast<std::uint32_t>(ordinal));
  return Context::add(address_, offset);
}

std::string DataTypeModel::default_invalid_message() const { return name() + " data type at " + Context::str(address_) + " isn't valid."; }

void DataTypeModel::invalid(const std::string& suffix) {
  std::string message = default_invalid_message();
  if (!suffix.empty()) message += " " + suffix;
  throw InvalidDataType(message);
}

Address DataTypeModel::end_address() {
  const int length = data_type_length();
  if (length == 0) throw InvalidDataType("Couldn't determine data type length for " + name() + ".");
  try {
    return Context::add(address_, length - 1);
  } catch (const AddressOutOfBounds&) {
    throw InvalidDataType(name() + " data type doesn't fit in memory at " + Context::str(address_) + ".");
  }
}

bool DataTypeModel::blocked_by_instructions() {
  const Address end = end_address();
  return ctx_.instruction_in(address_, end);
}

std::optional<Address> DataTypeModel::adjusted_address(std::optional<Address> map, int entries) {
  if (!map) return std::nullopt;
  if (entries == 0) {
    if (is_relative() ? *map == image_base_ : map->offset == 0) return std::nullopt;
  }
  return map;
}

bool DataTypeModel::valid_map(int entries, std::optional<Address> map) {
  if (entries == 0) {
    if (!map) return true;
    return is_relative() && image_base_ == *map;
  }
  if (!map) return false;
  return ctx_.loaded_and_initialized(*map);
}

void DataTypeModel::check_entry_count(const std::string& count_type, int actual, int max_valid) {
  check_non_negative(count_type, actual);
  check_against_max_count(count_type, actual, max_valid);
}

void DataTypeModel::check_non_negative(const std::string& count_type, int actual) {
  if (actual < 0) {
    throw InvalidDataType(name() + " data type at " + Context::str(address_) + " has a " + count_type + " count of " + std::to_string(actual) +
                          ", which seems incorrect.");
  }
}

void DataTypeModel::check_against_max_count(const std::string& count_type, int actual, int max_valid) {
  if (actual > max_valid) {
    throw InvalidDataType(name() + " data type at " + Context::str(address_) + " has a " + count_type + " count of " + std::to_string(actual) +
                          ", which exceeds the expected maximum of " + std::to_string(max_valid) + ".");
  }
}

// CreateDataCommand.

CreateDataCommand::CreateDataCommand(Context& ctx, std::shared_ptr<DataTypeModel> model, ApplyOptions apply)
    : ctx_(ctx), name_(model->name()), address_(model->address()), count_(model->count()), validation_(model->validation_options()), apply_(apply),
      model_(std::move(model)) {}

CreateDataCommand::CreateDataCommand(Context& ctx, std::string name, Address address, int count, ValidationOptions validation, ApplyOptions apply)
    : ctx_(ctx), name_(std::move(name)), address_(address), count_(count), validation_(validation), apply_(apply) {}

bool CreateDataCommand::apply() {
  try {
    return do_apply();
  } catch (const Canceled&) {
    return false;  // "User cancelled", a status message only
  }
}

DataTypePtr CreateDataCommand::data_type() { return model_->data_type(); }

bool CreateDataCommand::do_apply() {
  try {
    ctx_.check_canceled();
    DataTypeModel& model = create_model();
    model.validate();
    try {
      if (model.blocked_by_instructions()) {
        // The program's project path isn't known here; validate() has refused instructions in
        // this range already, so Java never gets here either.
        error(model.address(), "Cannot create data in /" + ctx_.program().name() + " using " + model.name() + " from " + Context::str(model.address()) +
                                   " to " + Context::str(model.end_address()) + " since there are instructions in the way.");
        return false;
      }
    } catch (const InvalidDataType& e) {
      error(model.address(), e.what());
      return false;
    }
    const bool created = create_data();
    bool success = true;
    try {
      create_markup();
    } catch (const InvalidInput& e) {
      // The markup failed; what the data leads to is still made.
      error(name_, address_, address_, e.what());
      success = false;
    }
    if (created && apply_.follow_data) success = create_associated_data();
    return success;
  } catch (const AddressOutOfBounds& e) {
    error(name_, address_, address_, e.what());
  } catch (const CodeUnitInsertion& e) {
    error(name_, address_, address_, e.what());
  } catch (const InvalidDataType& e) {
    error(name_, address_, address_, e.what());
  }
  return false;
}

bool CreateDataCommand::create_data() {
  DataTypePtr dt = data_type();
  if (dt == nullptr) throw CodeUnitInsertion("Unable to get data type from model, " + model_->name() + ".");
  if (!ctx_.loaded_and_initialized(address_)) {
    throw CodeUnitInsertion("Can't create an " + edit::TypeMaker::name_of(*dt) + " @ " + Context::str(address_) + " which isn't in loaded and initialized memory for " +
                            ctx_.program().name());
  }
  // A model whose type doesn't hold its count already is laid down as an array of them.
  if (!model_->data_type_based_on_count() && count_ > 1) dt = ctx_.array(dt, count_, ctx_.length(dt));
  ctx_.check_canceled();
  // matchingDataExists: the type is resolved into the program whether or not there's data of it.
  const DataTypePtr resolved = ctx_.resolve(dt);
  if (matching_data_exists(resolved, address_)) return false;
  ctx_.check_canceled();
  // DataUtilities.createData resolves it again, to the same type.
  ctx_.create_data(address_, resolved, clear_all());
  return true;
}

bool CreateDataCommand::matching_data_exists(const DataTypePtr& resolved, Address at) {
  const std::optional<std::int64_t> there = ctx_.model().data_type_id_at(at);
  return there && resolved->program_id && *there == *resolved->program_id;
}

void CreateDataCommand::error(Address bookmark, const std::string& message) {
  // Msg.error and the status message aren't kept in the program.
  if (apply_.create_bookmarks) ctx_.error_bookmark(bookmark, message);
}

void CreateDataCommand::error(const std::string& data_name, Address data, Address bookmark, const char* why) {
  std::string message = "Couldn't create " + data_name + " data @ " + Context::str(data) + ".";
  if (why != nullptr) message += " " + std::string(why);
  error(bookmark, message);
}

}  // namespace geryon::analysis::msvc
