#pragma once

// AbstractCreateDataTypeModel and AbstractCreateDataBackgroundCmd (ghidra.app.cmd.data): a model
// says whether a data type's structure is at an address, and a command lays it down with its
// labels, comments and what it refers to. The RTTI and exception handling models derive from them.

#include <memory>
#include <optional>
#include <string>

#include "msvc/context.hh"

namespace geryon::analysis::msvc {

/// AbstractCreateDataTypeModel. What it learns of its address it learns when made; validate()
/// says once whether the type fits there, and remembers.
class DataTypeModel {
 public:
  DataTypeModel(Context& ctx, int count, Address address, ValidationOptions options);
  virtual ~DataTypeModel() = default;
  DataTypeModel(const DataTypeModel&) = delete;
  DataTypeModel& operator=(const DataTypeModel&) = delete;

  /// getName.
  [[nodiscard]] virtual std::string name() const = 0;
  /// getDataType: the type, built the first time it's asked for; none where there can't be one.
  [[nodiscard]] virtual DataTypePtr data_type() = 0;
  /// getDataTypeLength.
  [[nodiscard]] virtual int data_type_length() = 0;

  /// validate: InvalidDataType with why where the type doesn't fit, the first time and after.
  void validate();
  [[nodiscard]] bool loaded_and_initialized_address() const { return loaded_and_initialized_; }
  [[nodiscard]] Address address() const { return address_; }
  [[nodiscard]] int count() const { return count_; }
  [[nodiscard]] const ValidationOptions& validation_options() const { return options_; }
  [[nodiscard]] bool data_type_based_on_count() const { return based_on_count_; }
  /// isBlockedByInstructions.
  [[nodiscard]] bool blocked_by_instructions();
  /// getEndAddress.
  [[nodiscard]] Address end_address();
  [[nodiscard]] Context& context() { return ctx_; }

  /// checkEntryCount, checkNonNegative and checkAgainstMaxCount.
  void check_entry_count(const std::string& count_type, int actual, int max_valid);
  void check_non_negative(const std::string& count_type, int actual);
  void check_against_max_count(const std::string& count_type, int actual, int max_valid);

 protected:
  /// validateModelSpecificInfo.
  virtual void validate_model_specific() = 0;
  /// checkDataType: before the general checks, for a model that can't measure its type.
  virtual void check_data_type() {}
  /// getAlignment.
  [[nodiscard]] virtual int alignment();
  /// fitsInSingleMemoryBlock.
  [[nodiscard]] virtual bool fits_in_single_block();
  /// checkValidity: the model's validated and valid, else InvalidDataType.
  void check_validity();
  /// checkValidity(ordinal): and Java's IllegalArgumentException for an entry outside the count.
  void check_validity(int ordinal);
  /// getSpecificMemBuffer's address: the entry of that ordinal, the type's length apart (an int
  /// product, as Java's).
  [[nodiscard]] Address specific_address(int ordinal, const DataTypePtr& type);
  /// isWindows: a Visual Studio or clang PE with a windows compiler spec.
  [[nodiscard]] bool is_windows();
  /// invalid(): InvalidDataType with the default message, and any more said.
  [[noreturn]] void invalid(const std::string& suffix = {});
  [[nodiscard]] std::string default_invalid_message() const;
  void set_data_type_based_on_count(bool on) { based_on_count_ = on; }
  [[nodiscard]] bool is_64bit() const { return is_64bit_; }
  /// isRelative: 64 bits for now.
  [[nodiscard]] bool is_relative() const { return is_64bit_; }
  [[nodiscard]] int default_pointer_size() const { return pointer_size_; }
  [[nodiscard]] bool valid_address() const { return valid_address_; }
  [[nodiscard]] bool initialized_address() const { return initialized_; }
  [[nodiscard]] bool executable_address() const { return executable_; }
  /// getAdjustedAddress and isValidMap, for the tables the exception models point at.
  [[nodiscard]] std::optional<Address> adjusted_address(std::optional<Address> map, int entries);
  [[nodiscard]] bool valid_map(int entries, std::optional<Address> map);

  Context& ctx_;
  Address image_base_;

 private:
  /// isValid: validated now if it hasn't been.
  [[nodiscard]] bool valid();
  void do_validate();

  int count_;
  Address address_;
  ValidationOptions options_;
  bool based_on_count_ = false;
  bool valid_address_ = false, initialized_ = false, executable_ = false, loaded_and_initialized_ = false;
  bool is_64bit_ = false;
  int pointer_size_ = 4;
  bool validated_ = false, valid_ = false;
  std::optional<std::string> failure_;  ///< exceptionMessage
};

/// AbstractCreateDataBackgroundCmd: a model's data, markup and what it leads to.
class CreateDataCommand {
 public:
  virtual ~CreateDataCommand() = default;
  CreateDataCommand(const CreateDataCommand&) = delete;
  CreateDataCommand& operator=(const CreateDataCommand&) = delete;

  /// applyTo: true if all of it went well.
  bool apply();

 protected:
  /// From a model and how to apply it.
  CreateDataCommand(Context& ctx, std::shared_ptr<DataTypeModel> model, ApplyOptions apply);
  /// From where the data goes: the model is made when it's applied.
  CreateDataCommand(Context& ctx, std::string name, Address address, int count, ValidationOptions validation, ApplyOptions apply);

  /// doApplyTo.
  virtual bool do_apply();
  /// createModel: the model, made if there's none for the command's address.
  virtual DataTypeModel& create_model() = 0;
  /// createData: false where the data's there already.
  virtual bool create_data();
  /// createMarkup: InvalidInput is caught, InvalidDataType ends the command.
  virtual void create_markup() = 0;
  /// createAssociatedData.
  virtual bool create_associated_data() = 0;
  /// The model's getDataType.
  [[nodiscard]] DataTypePtr data_type();
  /// matchingDataExists, once the type's resolved: data of it at the address already.
  [[nodiscard]] bool matching_data_exists(const DataTypePtr& resolved, Address at);
  /// handleErrorMessage(program, bookmarkAddress, message).
  void error(Address bookmark, const std::string& message);
  /// handleErrorMessage(program, dataName, dataAddress, bookmarkAddress, e).
  void error(const std::string& data_name, Address data, Address bookmark, const char* why);
  /// getClearDataMode: whether defined data in the way goes.
  [[nodiscard]] bool clear_all() const { return apply_.clear_defined_data; }
  [[nodiscard]] Address data_address() const { return address_; }
  void set_data_address(Address a) { address_ = a; }

  Context& ctx_;
  std::string name_;
  Address address_;
  int count_;
  ValidationOptions validation_;
  ApplyOptions apply_;
  std::shared_ptr<DataTypeModel> model_;
};

}  // namespace geryon::analysis::msvc
