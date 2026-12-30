#pragma once

#include <cstdint>
#include <map>
#include <unordered_map>
#include <optional>
#include <set>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/data.hh"
#include "geryon/program/instructions.hh"

namespace geryon::db {
struct Changes;
}

namespace geryon::program {

class Program;

/// A code unit (Listing.getCodeUnitAt): an instruction, a defined data item, or an
/// undefined byte of memory.
struct CodeUnit {
  enum class Kind : std::uint8_t { Instruction, Data, Undefined };
  Kind kind = Kind::Undefined;
  Address address;
  int length = 1;
  const InstructionReader::Stored* stored = nullptr;  ///< instructions
  const DefinedData* data = nullptr;                  ///< defined data

  [[nodiscard]] Address end() const { return {address.space, address.offset + static_cast<std::uint64_t>(length - 1)}; }
  [[nodiscard]] bool is_instruction() const { return kind == Kind::Instruction; }
};

/// The instructions and defined data, by address. They stay where they are as others come and go.
class CodeUnits {
 public:
  [[nodiscard]] static Result<CodeUnits> load(const Program& program, const DataTypeManager& types, const InstructionReader& instructions);
  /// The program's database changed by these records, which `instructions` has taken in.
  void apply(const Program& program, const DataTypeManager& types, const InstructionReader& instructions, const db::Changes& changes);
  /// The types changed: the defined data of these types (none: of every type) measured again, as
  /// a fresh load measures it (a structure grown by an edit to one instance is longer at every other).
  void types_changed(const Program& program, const DataTypeManager& types, const std::set<std::int64_t>* affected);

  [[nodiscard]] const std::map<Address, CodeUnit>& all() const { return units_; }
  [[nodiscard]] const std::map<Address, DefinedData>& data() const { return data_; }
  /// The defined unit that holds `a`, if any.
  [[nodiscard]] const CodeUnit* containing(Address a) const;
  /// What the Lengths map holds for the data at `a` (a dynamic type's length), if anything.
  [[nodiscard]] std::optional<int> stored_length(Address a) const {
    const auto it = lengths_.find(a);
    return it != lengths_.end() ? std::optional(it->second) : std::nullopt;
  }

 private:
  void measure(const Program& program, const DataTypeManager& types, Address a);
  std::map<Address, CodeUnit> units_;
  std::map<Address, DefinedData> data_;
  /// The defined data by type: what a type's change measures again, without looking at all of it.
  std::unordered_map<std::int64_t, std::set<Address>> data_by_type_;
  std::map<Address, int> lengths_;  // CodeManager's "Lengths" map, for dynamic types
};

}  // namespace geryon::program
