#pragma once

#include <map>
#include <optional>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/registers.hh"

namespace geryon::db {
struct Changes;
}

namespace geryon::program {

class Program;

/// The program's register values (ProgramRegisterContextDB): stored ranges per base
/// register over the language's and compiler's defaults.
class ProgramContext {
 public:
  [[nodiscard]] static Result<ProgramContext> load(const Program& program);
  /// The program's database changed by these records.
  void apply(const db::Changes& changes);

  /// getNonDefaultValue: the stored value covering the address.
  [[nodiscard]] std::optional<RegisterValue> stored(const Register& reg, Address a) const;
  /// getRegisterValueRangeContaining: the addresses around `a` over which nothing stored changes.
  [[nodiscard]] std::pair<Address, Address> range_containing(const Register& reg, Address a) const;
  /// getRegisterValueAddressRanges: where a value's stored for the register.
  [[nodiscard]] std::vector<std::pair<Address, Address>> ranges(const Register& reg) const;
  /// getDefaultValue.
  [[nodiscard]] std::optional<RegisterValue> default_value(const Register& reg, Address a) const;
  /// getRegisterValue: the stored value when it sets every bit, else the default with the
  /// stored bits over it.
  [[nodiscard]] std::optional<RegisterValue> value(const Register& reg, Address a) const;
  /// getRegistersWithValues: registers with stored or default values, in the order Java's
  /// HashSet of them iterates (by Register.hashCode, the register's offset).
  [[nodiscard]] const std::vector<const Register*>& with_values() const { return with_values_; }
  /// The same registers in the language's order (as registers().all()): the only ones value()
  /// can give anything for.
  [[nodiscard]] const std::vector<const Register*>& with_values_in_order() const { return with_values_in_order_; }

 private:
  struct Range {
    Address first, last;
    std::vector<std::uint8_t> bytes;  ///< mask, then value, over the base register
  };
  const Program* program_ = nullptr;
  void find_with_values();
  std::map<int, std::map<Address, Range>> stored_;  ///< by base register index, by first address
  std::vector<const Register*> with_values_, with_values_in_order_;
};

}  // namespace geryon::program
