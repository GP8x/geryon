#pragma once

// TypeDescriptorModel and CreateTypeDescriptorBackgroundCmd (ghidra.app.cmd.data): the
// TypeDescriptor of ehdata.h (RTTI 0), which RTTI and exception handling both point at, and
// RttiUtil's search for the type_info vftable every TypeDescriptor points at.

#include <memory>
#include <optional>
#include <string>

#include "geryon/demangle/demangled.hh"
#include "msvc/data_model.hh"

namespace geryon::analysis::msvc {

/// UndefinedValueException.
class UndefinedValue : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// RttiUtil's CommonRTTIMatchCounter: what the vftable pointers in front of the class names it's
/// shown vote for. A new address restarts the count unless more than two agree already, and six
/// in a row settle it.
class TypeInfoVote {
 public:
  /// accept: the pointer read in front of one name, none where it couldn't be read.
  void accept(std::optional<Address> pointed_to);
  [[nodiscard]] bool settled() const { return settled_; }
  [[nodiscard]] std::optional<Address> winner() const { return common_; }

 private:
  std::optional<Address> common_;
  int matching_ = 0;
  bool settled_ = false;
};

/// RttiUtil.findTypeInfoVftableAddress: the address most type names' descriptors point at, found
/// once for the run and shared by its analyzers (Java's cache lives as long as the Program).
[[nodiscard]] std::optional<Address> type_info_vftable(Context& ctx);

/// RttiUtil.promoteToClassNamespace: the namespace as a class.
[[nodiscard]] std::int64_t promote_to_class_namespace(Context& ctx, std::int64_t ns);

/// TypeDescriptorModel.
class TypeDescriptorModel : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "TypeDescriptor";

  TypeDescriptorModel(Context& ctx, Address address, ValidationOptions options);

  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override;
  /// getDataType(program): the structure, its first member a vftable pointer or a hash.
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);

  /// getSpareDataOffset and getNameOffset.
  [[nodiscard]] int spare_data_offset() const { return is_64bit() ? 8 : 4; }
  [[nodiscard]] int name_offset() const { return is_64bit() ? 16 : 8; }
  /// getVFTableAddress: none for 0; UndefinedValue where descriptors have a hash instead.
  [[nodiscard]] std::optional<Address> vf_table_address();
  /// getSpareDataAddress: none for 0.
  [[nodiscard]] std::optional<Address> spare_data_address();
  /// getTypeName: the mangled name.
  [[nodiscard]] std::string type_name();
  /// getOriginalTypename: none until it's been read.
  [[nodiscard]] const std::optional<std::string>& original_type_name() const { return original_type_name_; }
  /// getDemangledTypeDescriptor: "class ns::Name", none where it doesn't demangle to a class or struct.
  [[nodiscard]] std::optional<std::string> demangled_type_descriptor();
  /// getDescriptorName, getDescriptorTypeNamespace and getOriginalDescriptorTypeNamespace.
  [[nodiscard]] std::optional<std::string> descriptor_name();
  [[nodiscard]] std::optional<std::string> descriptor_type_namespace();
  [[nodiscard]] std::optional<std::string> original_descriptor_type_namespace();
  /// getComponentAddressOfTypeName.
  [[nodiscard]] std::optional<Address> component_address_of_type_name();
  /// getBaseAddress: where a descriptor whose name is at `name` starts.
  [[nodiscard]] static std::optional<Address> base_address(Context& ctx, Address name);
  /// validate(expectedVFTableAddress).
  void validate(std::optional<Address> expected_vf_table);
  using DataTypeModel::validate;
  /// getDescriptorAsNamespace: the class's namespace, made if need be; none where it can't be.
  [[nodiscard]] std::optional<std::int64_t> descriptor_as_namespace();

 protected:
  void check_data_type() override;
  void validate_model_specific() override;
  [[nodiscard]] int alignment() override;

 private:
  [[nodiscard]] static bool has_vf_pointer(Context& ctx);
  [[nodiscard]] static DataTypePtr build_data_type(Context& ctx);
  /// doGetTypeName: none where there's no name to read.
  [[nodiscard]] std::optional<std::string> do_get_type_name();
  [[nodiscard]] bool has_complex_type();
  void check_vf_table_pointer();
  void check_spare_data();
  void check_type_name();

  DataTypePtr data_type_;
  bool has_vf_pointer_ = false;
  std::optional<std::string> original_type_name_;
  int original_type_name_length_ = 0;  ///< in Java chars: a byte each
  demangle::NodePtr demangled_, original_demangled_;
  bool processed_name_ = false;
  std::optional<std::int64_t> namespace_;
};

/// CreateTypeDescriptorBackgroundCmd.
class CreateTypeDescriptorCommand : public CreateDataCommand {
 public:
  CreateTypeDescriptorCommand(Context& ctx, Address address, ValidationOptions validation, ApplyOptions apply);
  CreateTypeDescriptorCommand(Context& ctx, std::shared_ptr<TypeDescriptorModel> model, ApplyOptions apply);

 protected:
  DataTypeModel& create_model() override;
  bool create_data() override;
  void create_markup() override;
  bool create_associated_data() override { return true; }

 private:
  [[nodiscard]] TypeDescriptorModel& model() { return static_cast<TypeDescriptorModel&>(*model_); }
};

}  // namespace geryon::analysis::msvc
