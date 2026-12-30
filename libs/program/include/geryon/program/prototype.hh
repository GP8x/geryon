#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/functions.hh"

namespace geryon::program {

class AddressFactory;
class DataTypeManager;
class Program;
class RegisterModel;

namespace proto {
struct Env;
class ParamList;
}  // namespace proto

/// One calling convention of the compiler spec (PrototypeModel): where it puts parameters
/// and return values (ParamListStandard and its model rules), and its auto-parameters.
class PrototypeModel {
 public:
  [[nodiscard]] const std::string& name() const { return name_; }
  [[nodiscard]] bool has_this() const { return has_this_; }
  [[nodiscard]] int stackshift() const { return stackshift_; }
  [[nodiscard]] bool is_merged() const { return merged_; }
  /// getExtrapop: the stack change over a call; kUnknownExtrapop when it depends on the call.
  [[nodiscard]] int extrapop() const { return extrapop_; }
  static constexpr int kUnknownExtrapop = 0x8000;
  /// getStackParameterOffset: where the first non-exclusive stack <pentry> starts (its end,
  /// for a positive-growth stack); none without one.
  [[nodiscard]] std::optional<std::int64_t> stack_parameter_offset() const;
  /// getStackParameterAlignment: what the first stack <pentry> aligns to, or -1 without one.
  [[nodiscard]] int stack_parameter_alignment() const;

  /// getStorageLocations(program, types, addAutoParams, varargs): `types` is the return type,
  /// then each parameter's; the result is the return's storage, then each parameter's, with the
  /// auto-parameters (this, a hidden return pointer) where the convention puts them, unless
  /// `auto_params` is false (FillOutStructureHelper.computeParamAddress asks so).
  [[nodiscard]] std::vector<VariableStorage> storage_locations(std::span<const VarType> types, bool varargs, bool auto_params = true) const;
  /// getKilledByCallList.
  [[nodiscard]] const std::vector<Varnode>& killed_by_call() const { return killed_; }
  /// getReturnLocation, of an undefined `size` bytes.
  [[nodiscard]] VariableStorage return_location(int size) const;
  /// getArgLocation(index, null, an unsigned integer of `size` bytes).
  [[nodiscard]] VariableStorage arg_location(int index, int size) const;

 private:
  friend class CallingConventions;
  std::string name_;
  int extrapop_ = 0x8000;
  int stackshift_ = -1;
  bool has_this_ = false;
  bool merged_ = false;
  bool alias_ = false;
  std::vector<Varnode> killed_;
  std::shared_ptr<const proto::ParamList> input_, output_;
  const proto::Env* env_ = nullptr;
};

/// The program's calling conventions (BasicCompilerSpec's prototype models), from its
/// compiler spec. Unknown conventions fall back to the default as Ghidra's do.
class CallingConventions {
 public:
  CallingConventions();
  ~CallingConventions();
  CallingConventions(CallingConventions&&) noexcept;
  CallingConventions& operator=(CallingConventions&&) noexcept;

  [[nodiscard]] static Result<CallingConventions> load(const Program& program, const DataTypeManager& types);
  /// From a compiler spec alone; without `types` the models can be inspected but not used to
  /// assign storage.
  [[nodiscard]] static Result<CallingConventions> load(const lang::CompilerSpecInfo& spec, const RegisterModel& registers,
                                                       const AddressFactory& factory, bool big_endian,
                                                       const DataTypeManager* types);

  /// CompilerSpec.getCallingConvention: by name; "default" is the default model; unknown
  /// names have none.
  [[nodiscard]] const PrototypeModel* find(std::string_view name) const;
  [[nodiscard]] const PrototypeModel* default_model() const { return default_; }
  /// CompilerSpec.getCallingConventions' names.
  [[nodiscard]] std::vector<std::string> names() const;

 private:
  std::unique_ptr<proto::Env> env_;
  std::vector<std::unique_ptr<PrototypeModel>> models_;
  std::map<std::string, const PrototypeModel*, std::less<>> by_name_;
  const PrototypeModel* default_ = nullptr;
};

}  // namespace geryon::program
