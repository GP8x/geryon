#pragma once

// The RTTI models of Ghidra 12.2 (ghidra.app.cmd.data.rtti): the RTTICompleteObjectLocator
// (RTTI 4), RTTIClassHierarchyDescriptor (RTTI 3), RTTIBaseClassArray (RTTI 2) and
// RTTIBaseClassDescriptor (RTTI 1) MSVC lays down for each polymorphic class, the vftables the
// locators sit in front of, their Create*BackgroundCmd commands, and RttiUtil.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "msvc/type_descriptor.hh"

namespace geryon::analysis::msvc {

// What RttiUtil and the analyzer work out without a program.

/// ProgramMemoryUtil.getDirectAddressBytes: an address's offset in as many bytes as its space has.
[[nodiscard]] std::vector<std::uint8_t> direct_address_bytes(Address a, bool big_endian);
/// ProgramMemoryUtil.getImageBaseOffsets32Bytes: the offset from the image base, four bytes low first.
[[nodiscard]] std::vector<std::uint8_t> image_base_offset_bytes(Address a, Address image_base);
/// RttiUtil.replaceSymbolWithNoTicks's name: a name starting with ` loses its ` and ' characters;
/// none for any other.
[[nodiscard]] std::optional<std::string> without_ticks(std::string_view name);

// RttiUtil.

/// createTypeInfoVftableSymbol: type_info::vftable at the address, the class made if need be.
void create_type_info_vftable_symbol(Context& ctx, Address a);
/// createSymbolFromDemangledType: a label in the descriptor's class named by the suffix, unless one
/// is there; true if one was made or fixed.
bool create_symbol_from_demangled_type(Context& ctx, Address a, TypeDescriptorModel& rtti0, const std::string& suffix);
/// getVfTableCount: the pointers from `table` that look like a vftable's.
[[nodiscard]] int vf_table_count(Context& ctx, Address table);
/// getOriginalDescriptorTypeNamespace: the class's name, the mangled one where it doesn't demangle.
[[nodiscard]] std::string original_descriptor_type_namespace(TypeDescriptorModel& rtti0);

class Rtti1Model;
class Rtti2Model;
class Rtti3Model;

/// Rtti4Model: RTTICompleteObjectLocator.
class Rtti4Model : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "RTTICompleteObjectLocator";
  static constexpr int kRtti0PointerOffset = 12;
  static constexpr int kRtti3PointerOffset = 16;

  Rtti4Model(Context& ctx, Address address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override;
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);
  /// getRtti0Address.
  [[nodiscard]] std::optional<Address> rtti0_address();
  /// refersToRtti0: directly, and through its class hierarchy descriptor.
  [[nodiscard]] bool refers_to_rtti0(Address rtti0);
  [[nodiscard]] std::shared_ptr<TypeDescriptorModel> rtti0_model();
  [[nodiscard]] std::shared_ptr<Rtti3Model> rtti3_model();

 protected:
  void validate_model_specific() override;

 private:
  [[nodiscard]] static DataTypePtr build_data_type(Context& ctx);

  DataTypePtr data_type_;
  std::shared_ptr<TypeDescriptorModel> rtti0_;
  std::shared_ptr<Rtti3Model> rtti3_;
};

/// Rtti3Model: RTTIClassHierarchyDescriptor.
class Rtti3Model : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "RTTIClassHierarchyDescriptor";

  Rtti3Model(Context& ctx, Address address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override;
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);
  /// getSimpleDataType and setRtti1DataType: the structure before and after its base class array
  /// pointer is made to point at the base class descriptor.
  [[nodiscard]] static DataTypePtr simple_data_type(Context& ctx);
  static void set_rtti1_data_type(Context& ctx, const DataTypePtr& rtti3, const DataTypePtr& rtti1);
  /// getRtti1Count(program, address): 0 where it can't be read.
  [[nodiscard]] static int rtti1_count(Context& ctx, Address rtti3);
  [[nodiscard]] bool refers_to_rtti0(Address rtti0);
  [[nodiscard]] std::shared_ptr<TypeDescriptorModel> rtti0_model();
  [[nodiscard]] std::shared_ptr<Rtti2Model> rtti2_model();

 protected:
  void validate_model_specific() override;

 private:
  [[nodiscard]] static std::optional<Address> rtti2_address(Context& ctx, Address rtti3);

  DataTypePtr data_type_;
  std::shared_ptr<Rtti2Model> rtti2_;
};

/// Rtti2Model: RTTIBaseClassArray, a count of references to base class descriptors.
class Rtti2Model : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "RTTIBaseClassArray";

  Rtti2Model(Context& ctx, int rtti1_count, Address address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override;
  /// getIndividualEntryDataType and getSimpleIndividualEntryDataType.
  [[nodiscard]] static DataTypePtr entry_data_type(Context& ctx, const DataTypePtr& rtti1);
  [[nodiscard]] static DataTypePtr simple_entry_data_type(Context& ctx);
  [[nodiscard]] bool refers_to_rtti0(Address rtti0);
  [[nodiscard]] std::shared_ptr<TypeDescriptorModel> rtti0_model();
  [[nodiscard]] std::shared_ptr<Rtti1Model> rtti1_model(int index);

 protected:
  void validate_model_specific() override;

 private:
  void validate_rtti1_entry(Address entry);
  [[nodiscard]] int entries(Address rtti2);  ///< getNumEntries
  [[nodiscard]] bool valid_ref_data(Address entry);

  DataTypePtr data_type_;
  int entry_size_ = 4;
  std::vector<std::shared_ptr<Rtti1Model>> rtti1_;
};

/// Rtti1Model: RTTIBaseClassDescriptor.
class Rtti1Model : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "RTTIBaseClassDescriptor";

  Rtti1Model(Context& ctx, Address address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override;
  [[nodiscard]] static DataTypePtr data_type_of(Context& ctx);
  /// getSimpleDataType and setRtti3DataType.
  [[nodiscard]] static DataTypePtr simple_data_type(Context& ctx);
  static void set_rtti3_data_type(Context& ctx, const DataTypePtr& rtti1, const DataTypePtr& rtti3);
  [[nodiscard]] std::optional<Address> rtti0_address();
  /// getMDisp, getPDisp, getVDisp and getAttributes.
  [[nodiscard]] int mdisp() { return pmd_value(0); }
  [[nodiscard]] int pdisp() { return pmd_value(1); }
  [[nodiscard]] int vdisp() { return pmd_value(2); }
  [[nodiscard]] int attributes();
  [[nodiscard]] bool refers_to_rtti0(Address rtti0);
  /// getRtti0Model and getRtti3Model: none for an invalid model.
  [[nodiscard]] std::shared_ptr<TypeDescriptorModel> rtti0_model();
  [[nodiscard]] std::shared_ptr<Rtti3Model> rtti3_model();

 protected:
  void validate_model_specific() override;

 private:
  [[nodiscard]] int pmd_value(int ordinal);

  DataTypePtr data_type_;
  std::shared_ptr<TypeDescriptorModel> rtti0_;
  std::shared_ptr<Rtti3Model> rtti3_;
};

/// VfTableModel: an array of pointers to virtual functions, its locator in front of it.
class VfTableModel : public DataTypeModel {
 public:
  static constexpr std::string_view kDataTypeName = "vftable";

  VfTableModel(Context& ctx, Address address, ValidationOptions options);
  [[nodiscard]] std::string name() const override { return std::string(kDataTypeName); }
  [[nodiscard]] DataTypePtr data_type() override;
  [[nodiscard]] int data_type_length() override;
  [[nodiscard]] int element_count() const { return element_count_; }
  /// getVirtualFunctionPointer.
  [[nodiscard]] std::optional<Address> virtual_function_pointer(int index);
  [[nodiscard]] std::shared_ptr<TypeDescriptorModel> rtti0_model();

 protected:
  void validate_model_specific() override;

 private:
  DataTypePtr data_type_;
  bool data_type_made_ = false;
  int element_count_ = 0;
  std::shared_ptr<Rtti4Model> rtti4_;
};

// The commands.

/// CreateRtti1BackgroundCmd.
class CreateRtti1Command : public CreateDataCommand {
 public:
  CreateRtti1Command(Context& ctx, std::shared_ptr<Rtti1Model> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override;
  bool create_associated_data() override;

 private:
  [[nodiscard]] Rtti1Model& model() { return static_cast<Rtti1Model&>(*model_); }
};

/// CreateRtti2BackgroundCmd.
class CreateRtti2Command : public CreateDataCommand {
 public:
  CreateRtti2Command(Context& ctx, std::shared_ptr<Rtti2Model> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override;
  bool create_associated_data() override;

 private:
  [[nodiscard]] Rtti2Model& model() { return static_cast<Rtti2Model&>(*model_); }
};

/// CreateRtti3BackgroundCmd.
class CreateRtti3Command : public CreateDataCommand {
 public:
  CreateRtti3Command(Context& ctx, std::shared_ptr<Rtti3Model> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override;
  bool create_associated_data() override;

 private:
  [[nodiscard]] Rtti3Model& model() { return static_cast<Rtti3Model&>(*model_); }
};

/// CreateRtti4BackgroundCmd over many locators: each laid down, then their vftables found at once.
class CreateRtti4Command : public CreateDataCommand {
 public:
  /// `blocks`: where the vftables are looked for, as ranges.
  CreateRtti4Command(Context& ctx, std::vector<Address> addresses, program::AddressSet blocks, ValidationOptions validation, ApplyOptions apply);

 protected:
  bool do_apply() override;
  DataTypeModel& create_model() override;
  void create_markup() override;
  bool create_associated_data() override;

 private:
  [[nodiscard]] Rtti4Model& model() { return static_cast<Rtti4Model&>(*model_); }
  bool create_vf_tables(const std::vector<Address>& locators);

  std::vector<Address> locations_;
  program::AddressSet blocks_;
};

/// CreateVfTableBackgroundCmd.
class CreateVfTableCommand : public CreateDataCommand {
 public:
  CreateVfTableCommand(Context& ctx, std::shared_ptr<VfTableModel> model, ApplyOptions apply) : CreateDataCommand(ctx, std::move(model), apply) {}

 protected:
  DataTypeModel& create_model() override { return *model_; }
  void create_markup() override;
  bool create_associated_data() override;

 private:
  [[nodiscard]] VfTableModel& model() { return static_cast<VfTableModel&>(*model_); }
  bool table_markup();
  bool meta_markup();
  bool table_terminator();
  bool meta_pointer();
};

}  // namespace geryon::analysis::msvc
