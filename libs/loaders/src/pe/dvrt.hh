#pragma once

// The dynamic value relocation table load config points at, as Ghidra's
// ghidra.app.util.bin.format.pe.dvrt reads it: ImageDynamicRelocationTable's relocations,
// their headers (the four kinds of block with their entries, the function overrides with their
// RVAs, base relocations and BDD nodes, and the bytes of the kinds it doesn't know), as the list of
// what LoadConfigDataDirectory's markup makes of them, in its order.

#include <array>
#include <cstdint>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/loaders/bytes.hh"

namespace geryon::loaders::pe::dvrt {

/// What markup makes where an item is.
enum class Kind : std::uint8_t {
  Table,              ///< IMAGE_DYNAMIC_RELOCATION_TABLE
  Relocation,         ///< IMAGE_DYNAMIC_RELOCATION, its Symbol a DvrtType
  UnknownRelocation,  ///< IMAGE_DYNAMIC_RELOCATION_UNKNOWN, its Symbol a qword (dword on PE32)
  Bytes,              ///< byte[n]: an unsupported header's data
  ImportBlock,        ///< IMAGE_IMPORT_CONTROL_TRANSFER
  ImportEntry,        ///< IMAGE_IMPORT_CONTROL_TRANSFER_DYNAMIC_RELOCATION
  IndirBlock,         ///< IMAGE_INDIR_CONTROL_TRANSFER
  IndirEntry,         ///< IMAGE_INDIR_CONTROL_TRANSFER_DYNAMIC_RELOCATION
  SwitchBlock,        ///< IMAGE_SWITCHTABLE_BRANCH
  SwitchEntry,        ///< IMAGE_SWITCHTABLE_BRANCH_DYNAMIC_RELOCATION
  Arm64xBlock,        ///< IMAGE_ARM64X
  Arm64xEntry,        ///< IMAGE_ARM64X_DYNAMIC_RELOCATION
  Value,              ///< an ARM64X entry's value: byte, word, dword or qword (n bytes)
  OverrideHeader,     ///< IMAGE_FUNCTION_OVERRIDE_HEADER
  OverrideEntry,      ///< IMAGE_FUNCTION_OVERRIDE_DYNAMIC_RELOCATION
  Dword,              ///< a function override's RVA
  BaseRelocation,     ///< IMAGE_BASE_RELOCATION
  Word,               ///< a base relocation's type and offset
  BddInfo,            ///< IMAGE_BDD_INFO
  BddNode,            ///< IMAGE_BDD_DYNAMIC_RELOCATION
  Plate,              ///< a relocation's plate comment: its DvrtType's name (n, an index into kTypes)
};

struct Item {
  std::int64_t rva = 0;
  std::int32_t n = 0;  ///< Bytes and Value: the length; Plate: the DvrtType
  Kind kind = Kind::Table;
};

/// DvrtType's constants, in declaration order.
inline constexpr std::array<std::pair<std::string_view, std::int64_t>, 9> kTypes = {{
    {"IMAGE_DYNAMIC_RELOCATION_GUARD_RF_PROLOGUE", 1},
    {"IMAGE_DYNAMIC_RELOCATION_GUARD_RF_EPILOGUE", 2},
    {"IMAGE_DYNAMIC_RELOCATION_IMPORT_CONTROL_TRANSFER", 3},
    {"IMAGE_DYNAMIC_RELOCATION_INDIR_CONTROL_TRANSFER", 4},
    {"IMAGE_DYNAMIC_RELOCATION_SWITCHABLE_BRANCH", 5},
    {"IMAGE_DYNAMIC_RELOCATION_ARM64X", 6},
    {"IMAGE_DYNAMIC_RELOCATION_FUNCTION_OVERRIDE", 7},
    {"IMAGE_DYNAMIC_RELOCATION_ARM64_KERNEL_IMPORT_CALL_TRANSFER", 8},
    {"IMAGE_DYNAMIC_RELOCATION_UNKNOWN", 0x100},
}};
inline constexpr int kUnknown = 8;

/// ImageDynamicRelocationTable's constructor from `file_offset`, the table at `rva`: the items its
/// markup makes, in order. IoError for what runs out (nothing of it is kept).
[[nodiscard]] std::vector<Item> read(const ByteProvider& provider, std::int64_t file_offset, std::int64_t rva, bool wide);

}  // namespace geryon::loaders::pe::dvrt
