#pragma once

#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"

namespace geryon::program {

/// A register as Ghidra models it (RegisterBuilder, Register): trimmed to the bytes its bits
/// occupy, with a parent (the smallest whole-byte register containing it) and a base (the
/// topmost ancestor), whose bytes hold its stored values.
struct Register {
  std::string name;
  std::vector<std::string> aliases;
  const AddressSpace* space = nullptr;
  std::uint64_t offset = 0;
  int num_bytes = 0;
  int lsb = 0;  ///< within its own bytes
  int bit_length = 0;
  bool big_endian = false;
  bool context = false;  ///< processor context: a context field, or a register holding one
  bool follows_flow = true;
  bool hidden = false;  ///< not shown to users (the .pspec's hidden="true")
  int parent = -1;
  int base = -1;         ///< index of the base register (itself for a base register)
  int lsb_in_base = 0;   ///< 0 for base registers, as Register leaves it

  [[nodiscard]] int min_bytes() const { return (bit_length + 7) / 8; }
};

/// A register's bits within its base register: a mask and a value, big-endian, each as wide
/// as the base register (RegisterValue).
class RegisterValue {
 public:
  RegisterValue() = default;
  /// From stored bytes (mask, then value), resized to the base register as Ghidra does.
  RegisterValue(const Register& reg, const Register& base, std::span<const std::uint8_t> bytes);
  /// A whole value for `reg` (every bit of it set in the mask).
  static RegisterValue of(const Register& reg, const Register& base, std::span<const std::uint8_t> big_endian_value);

  /// Every bit of the register is set / any bit is.
  [[nodiscard]] bool has_value() const;
  [[nodiscard]] bool has_any_value() const;
  /// combineValues: `other`'s set bits replace these.
  [[nodiscard]] RegisterValue combine(const RegisterValue& other) const;
  /// The register's value bits as lower-case hex without leading zeros
  /// (getUnsignedValueIgnoreMask().toString(16)).
  [[nodiscard]] std::string unsigned_hex() const;
  /// getUnsignedValue().longValue().
  [[nodiscard]] std::uint64_t unsigned_value() const;
  /// The same bytes seen as another register of the same base (getRegisterValue).
  [[nodiscard]] RegisterValue as(const Register& reg) const;
  [[nodiscard]] const std::vector<std::uint8_t>& bytes() const { return bytes_; }

 private:
  void apply_mask();
  const Register* reg_ = nullptr;
  const Register* base_ = nullptr;
  std::vector<std::uint8_t> bytes_;  ///< mask, then value
};

/// The language's registers (RegisterManager), with the .pspec's renames and aliases.
class RegisterModel {
 public:
  [[nodiscard]] static Result<RegisterModel> build(const std::vector<lang::RegisterDef>& defs,
                                                   const lang::ProcessorSpecInfo& pspec, const AddressFactory& factory);

  /// In the order RegisterBuilder added them (Language.getRegisters).
  [[nodiscard]] const std::vector<Register>& all() const { return registers_; }
  /// By name or alias, or their lower- or upper-case forms (RegisterManager.getRegister).
  [[nodiscard]] const Register* find(std::string_view name) const;
  [[nodiscard]] const Register& base(const Register& r) const { return registers_[static_cast<std::size_t>(r.base)]; }
  [[nodiscard]] bool is_base(const Register& r) const { return &base(r) == &r; }
  /// RegisterManager.getRegister(address, size): the smallest non-context register whose
  /// bytes start there (big-endian: end there) with that size; size 0 asks for the largest.
  /// Only register spaces and spaces with registers mapped into them have any.
  [[nodiscard]] const Register* at(const AddressSpace* space, std::uint64_t offset, int size) const;
  /// Language.getProgramCounter.
  [[nodiscard]] const Register* program_counter() const { return program_counter_ >= 0 ? &registers_[static_cast<std::size_t>(program_counter_)] : nullptr; }

 private:
  int program_counter_ = -1;
  std::vector<Register> registers_;
  std::map<std::string, int, std::less<>> names_;
  std::map<std::tuple<const AddressSpace*, std::uint64_t, int>, int> by_size_;
};

/// Processor Options: settings of FIELD=value (decimal, or 0x hex) as the base context
/// register's value, each named context field of the language set over the others (Ghidra's
/// ProcessorStateDialog.okCallback). Fields it hasn't, or values that don't read, are passed over;
/// none when nothing's left.
[[nodiscard]] std::optional<RegisterValue> processor_options_context(const RegisterModel& registers, const std::vector<std::string>& options);

/// A <context_data> setting resolved to its register, over a range of one space.
struct ContextDefault {
  const Register* reg = nullptr;
  RegisterValue value;  ///< at base-register width
  const AddressSpace* space = nullptr;
  std::uint64_t first = 0, last = 0;
};

/// Resolves .pspec then .cspec settings (Language and CompilerSpec.applyContextSettings).
/// Settings naming an unknown register, or one of the wrong kind, are skipped.
[[nodiscard]] Result<std::vector<ContextDefault>> resolve_context_defaults(
    const RegisterModel& registers, const AddressFactory& factory, const std::vector<lang::ContextSetting>& settings);

/// The same settings as ranges that don't overlap, each with what's left once the later ones
/// have won, sorted by context_default_order for looking up an address.
[[nodiscard]] std::vector<ContextDefault> flatten_context_defaults(const std::vector<ContextDefault>& defaults);

/// Whether `d` ends below `offset` in the order of (base register, space, range).
[[nodiscard]] bool context_default_below(const ContextDefault& d, int base, const AddressSpace* space, std::uint64_t offset);

}  // namespace geryon::program
