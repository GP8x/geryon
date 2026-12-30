#pragma once

// The exception handling models of Ghidra 12.2's MicrosoftCodeAnalyzer
// (ghidra.app.cmd.data.exceptionhandling): the FuncInfo MSVC's C++ frame handler reads for a
// function that handles exceptions, and the tables it points at (the unwind map, the try block map
// and the catch handlers its entries point at, the IP to state map, the ES type list), with their
// Create*BackgroundCmd commands and EHCatchHandlerTypeModifier. The PE exception handling analyzer
// lays them down from each FuncInfo it finds.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include "msvc/type_descriptor.hh"

namespace geryon::analysis::msvc {

/// PEExceptionAnalyzer's pattern for a FuncInfo's magic number, as RegExByteMatcher matches four
/// bytes: the low byte 0x20, 0x21 or 0x22, then 0x05 and 0x93, then 0x19 with any of the three
/// bbtFlags bits above it (in memory's order). Java's character classes list their bytes with
/// commas between, so a ',' (0x2c) matches either end too; no FuncInfo has one, so validation
/// turns those away.
[[nodiscard]] bool matches_func_info_magic(const std::uint8_t* bytes, bool big_endian);

/// EHCatchHandlerTypeModifier: a HandlerType's adjectives.
class CatchHandlerTypeModifier {
 public:
  explicit CatchHandlerTypeModifier(std::int32_t modifiers) : modifiers_(static_cast<std::uint32_t>(modifiers)) {}
  [[nodiscard]] bool is_const() const { return bit(0x1); }
  [[nodiscard]] bool is_volatile() const { return bit(0x2); }
  [[nodiscard]] bool is_unaligned() const { return bit(0x4); }
  [[nodiscard]] bool is_by_reference() const { return bit(0x8); }
  [[nodiscard]] bool is_resumable() const { return bit(0x10); }
  [[nodiscard]] bool is_all_catch() const { return bit(0x40); }
  [[nodiscard]] bool is_complus() const { return bit(0x80000000U); }

 private:
  [[nodiscard]] bool bit(std::uint32_t b) const { return (modifiers_ & b) == b; }
  std::uint32_t modifiers_;
};

class EHUnwindModel;
class EHTryBlockModel;
class EHCatchHandlerModel;
class EHIPToStateModel;
class EHESTypeListModel;

/// EHFunctionInfoModel: FuncInfo, its version told by its magic number.
class EHFunctionInfoModel : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "FuncInfo";
  static constexpr int kMagicV1 = 0x19930520;
  static constexpr int kMagicV2 = 0x19930521;
  static constexpr int kMagicV3 = 0x19930522;

  EHFunctionInfoModel(Context& ctx, Address address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  /// getDataType: none without a valid magic number.
  [[nodiscard]] DataTypePtr data_type() override;
  /// getDataTypeLength: worked out from the version when the model's made, 0 without one.
  [[nodiscard]] int data_type_length() override { return data_type_length_; }
  /// getVersionNumber: 1 to 3, -1 without a valid magic number.
  [[nodiscard]] int version() const { return version_; }
  /// doGetDataTypeLength: the structure's length for a version, relative (64-bit) or not.
  [[nodiscard]] static int length_of(int version, bool relative, int pointer_size);

  /// validateCounts and validateLocationsInSameBlock.
  void validate_counts(int max_count);
  void validate_locations_in_same_block();

  /// getUnwindModel, getUnwindCount, getUnwindMapAddress and getComponentAddressOfUnwindMapAddress;
  /// and their like for the try block map and the IP to state map.
  [[nodiscard]] std::shared_ptr<EHUnwindModel> unwind_model();
  [[nodiscard]] int unwind_count();
  [[nodiscard]] std::optional<Address> unwind_map_address();
  [[nodiscard]] Address component_address_of_unwind_map_address();
  [[nodiscard]] std::shared_ptr<EHTryBlockModel> try_block_model();
  [[nodiscard]] int try_block_count();
  [[nodiscard]] std::optional<Address> try_block_map_address();
  [[nodiscard]] Address component_address_of_try_block_map_address();
  [[nodiscard]] std::shared_ptr<EHIPToStateModel> ip_to_state_model();
  [[nodiscard]] int ip_to_state_count();
  [[nodiscard]] std::optional<Address> ip_to_state_map_address();
  [[nodiscard]] Address component_address_of_ip_to_state_map_address();
  /// getESTypeListModel, getESTypeListAddress and getComponentAddressOfESTypeListAddress:
  /// UndefinedValue for a version 1 FuncInfo, and from the model for one without a list.
  [[nodiscard]] std::shared_ptr<EHESTypeListModel> es_type_list_model();
  [[nodiscard]] std::optional<Address> es_type_list_address();
  [[nodiscard]] Address component_address_of_es_type_list_address();

 protected:
  void check_data_type() override;
  void validate_model_specific() override;

 private:
  [[nodiscard]] bool valid_magic() const { return version_ > 0; }
  [[nodiscard]] static DataTypePtr build_data_type(Context& ctx, int version);
  void validate_in_same_block(std::optional<Address> reference, const std::string& component, const program::MemoryBlock* block);

  int version_ = -1;
  int data_type_length_ = 0;
  DataTypePtr data_type_;
  std::shared_ptr<EHUnwindModel> unwind_;
  std::shared_ptr<EHTryBlockModel> try_block_;
  std::shared_ptr<EHIPToStateModel> ip_to_state_;
  std::shared_ptr<EHESTypeListModel> es_type_list_;
};

/// EHUnwindModel: UnwindMapEntry, the states and the actions that unwind them.
class EHUnwindModel : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "UnwindMapEntry";

  EHUnwindModel(Context& ctx, int count, std::optional<Address> address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override { return ctx_.length(data_type()); }
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);
  /// getActionAddress: none where there's no action. getComponentAddressOfActionAddress.
  [[nodiscard]] std::optional<Address> action_address(int ordinal);
  [[nodiscard]] Address component_address_of_action_address(int ordinal);

 protected:
  void validate_model_specific() override;

 private:
  DataTypePtr data_type_;
};

/// EHTryBlockModel: TryBlockMapEntry, a try's states and its catch handlers.
class EHTryBlockModel : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "TryBlockMapEntry";

  EHTryBlockModel(Context& ctx, int count, std::optional<Address> address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override { return ctx_.length(data_type()); }
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);
  /// getCatchHandlerModel: a new one each time, as Java's.
  [[nodiscard]] std::shared_ptr<EHCatchHandlerModel> catch_handler_model(int ordinal);
  [[nodiscard]] int catch_handler_count(int ordinal);
  [[nodiscard]] std::optional<Address> catch_handler_map_address(int ordinal);
  [[nodiscard]] Address component_address_of_catch_handler_map_address(int ordinal);

 protected:
  void validate_model_specific() override;

 private:
  DataTypePtr data_type_;
};

/// EHCatchHandlerModel: HandlerType, what a catch catches and where its handler is.
class EHCatchHandlerModel : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "HandlerType";

  EHCatchHandlerModel(Context& ctx, int count, std::optional<Address> address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override { return ctx_.length(data_type()); }
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);
  /// getTypeDescriptorModel: none where the entry has no type descriptor.
  [[nodiscard]] std::shared_ptr<TypeDescriptorModel> type_descriptor_model(int ordinal);
  [[nodiscard]] std::optional<Address> type_descriptor_address(int ordinal);
  [[nodiscard]] Address component_address_of_type_descriptor_address(int ordinal);
  [[nodiscard]] std::optional<Address> catch_handler_address(int ordinal);
  [[nodiscard]] Address component_address_of_catch_handler_address(int ordinal);
  /// getModifiers.
  [[nodiscard]] CatchHandlerTypeModifier modifiers(int ordinal);
  /// getCatchHandlerName: "Catch", or "Catch_All" for a catch (...).
  [[nodiscard]] std::string catch_handler_name(int ordinal);

 protected:
  void validate_model_specific() override;

 private:
  DataTypePtr data_type_;
};

/// EHIPToStateModel: IPToStateMapEntry, the state from each instruction address on.
class EHIPToStateModel : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "IPToStateMapEntry";

  EHIPToStateModel(Context& ctx, int count, std::optional<Address> address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override { return ctx_.length(data_type()); }
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);

 protected:
  void validate_model_specific() override;

 private:
  DataTypePtr data_type_;
};

/// EHESTypeListModel: ESTypeList, the types an exception specification allows.
class EHESTypeListModel : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "ESTypeList";

  EHESTypeListModel(Context& ctx, Address address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override { return ctx_.length(data_type()); }
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);
  [[nodiscard]] std::shared_ptr<EHCatchHandlerModel> catch_handler_model();
  [[nodiscard]] int handler_type_count();
  [[nodiscard]] std::optional<Address> handler_type_map_address();
  [[nodiscard]] Address component_address_of_handler_type_map_address();

 protected:
  void validate_model_specific() override;

 private:
  DataTypePtr data_type_;
};

// The commands.

/// CreateEHFuncInfoBackgroundCmd: the FuncInfo, then each table it points at.
class CreateEHFuncInfoCommand : public CreateDataCommand {
 public:
  CreateEHFuncInfoCommand(Context& ctx, Address address, ValidationOptions validation, ApplyOptions apply)
      : CreateDataCommand(ctx, std::string(EHFunctionInfoModel::kDataTypeName), address, 1, validation, apply) {}

 protected:
  DataTypeModel& create_model() override;
  void create_markup() override {}
  bool create_associated_data() override;

 private:
  [[nodiscard]] EHFunctionInfoModel& model() { return static_cast<EHFunctionInfoModel&>(*model_); }
  bool unwind_map_entries();
  bool try_block_map_entries();
  bool ip_to_state_map_entries();
  bool es_type_list_entries();
};

/// CreateEHUnwindMapBackgroundCmd: the entries, and each action labeled and made a function.
class CreateEHUnwindMapCommand : public CreateDataCommand {
 public:
  CreateEHUnwindMapCommand(Context& ctx, std::shared_ptr<EHUnwindModel> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override {}
  bool create_associated_data() override;

 private:
  [[nodiscard]] EHUnwindModel& model() { return static_cast<EHUnwindModel&>(*model_); }
};

/// CreateEHTryBlockMapBackgroundCmd: the entries, then each one's catch handlers.
class CreateEHTryBlockMapCommand : public CreateDataCommand {
 public:
  CreateEHTryBlockMapCommand(Context& ctx, std::shared_ptr<EHTryBlockModel> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override {}
  bool create_associated_data() override;

 private:
  [[nodiscard]] EHTryBlockModel& model() { return static_cast<EHTryBlockModel&>(*model_); }
};

/// CreateEHCatchHandlerMapBackgroundCmd: the entries, each handler labeled and made a function,
/// then the type descriptors they catch.
class CreateEHCatchHandlerMapCommand : public CreateDataCommand {
 public:
  CreateEHCatchHandlerMapCommand(Context& ctx, std::shared_ptr<EHCatchHandlerModel> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override;
  bool create_associated_data() override;

 private:
  [[nodiscard]] EHCatchHandlerModel& model() { return static_cast<EHCatchHandlerModel&>(*model_); }
};

/// CreateEHIPToStateMapBackgroundCmd: the entries; their image base offsets get their references
/// from the data itself.
class CreateEHIPToStateMapCommand : public CreateDataCommand {
 public:
  CreateEHIPToStateMapCommand(Context& ctx, std::shared_ptr<EHIPToStateModel> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override {}
  bool create_associated_data() override { return true; }
};

/// CreateEHESTypeListBackgroundCmd: the list, then the catch handlers it holds.
class CreateEHESTypeListCommand : public CreateDataCommand {
 public:
  CreateEHESTypeListCommand(Context& ctx, std::shared_ptr<EHESTypeListModel> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override {}
  bool create_associated_data() override;

 private:
  [[nodiscard]] EHESTypeListModel& model() { return static_cast<EHESTypeListModel&>(*model_); }
};

}  // namespace geryon::analysis::msvc
