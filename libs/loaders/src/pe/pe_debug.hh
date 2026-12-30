#pragma once

// AbstractPeDebugLoader's input, read as DebugDirectoryParser and the debug package read it: the
// debug directories and what processDebug takes of them (Misc, Fixup, CodeView's PDB info and
// NB09/NB11 symbol table, COFF's symbols), shared by the PE and DBG loaders.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/pe/pe_header.hh"
#include "geryon/loaders/bytes.hh"

namespace geryon::loaders::pe {

using namespace formats::pe;  // NOLINT(google-build-using-namespace): the headers' reader, libs/formats'

/// BinaryReader.readNextUnicodeString(n): n UTF-16 units, trailing nulls dropped, as UTF-8; none
/// for up to the terminator, `read` getting how many were read.
[[nodiscard]] std::string utf16_text(const BinaryReader& r, std::uint64_t at, std::optional<int> units, int* read = nullptr);
/// BinaryReader.readAsciiString: the bytes to the terminator (EOF before one is an IoError).
[[nodiscard]] std::string ascii_bytes(const BinaryReader& r, std::uint64_t at);

namespace debug {

struct PdbInfo {
  bool dot_net = false;  ///< RSDS (PdbInfoDotNet), else NB10 (PdbInfoCodeView)
  std::string magic, path;
  std::int32_t offset = 0, signature = 0, age = 0;
  std::uint8_t guid[16] = {};
};
struct DebugDirectory {
  std::int32_t type = 0, size_of_data = 0, address_of_raw_data = 0, pointer_to_raw_data = 0;
};
/// DebugMisc: the record's header and its data, Java's null where it couldn't be read.
struct DebugMisc {
  DebugDirectory dir;
  std::int32_t data_type = 0, length = 0;
  bool unicode = false;
  std::optional<std::string> actual;
  std::int64_t units = 0;  ///< actualData.length(): its chars
};
/// DebugCOFFSymbolsHeader: its line numbers and every 18-byte record of its symbol table.
struct CoffDebugLine {
  std::int32_t virtual_address = 0;
  int line = 0;
};
struct CoffDebug {
  bool has_table = false;  ///< its pointer passed checkPointer
  std::vector<CoffDebugLine> lines;
  std::vector<pe::CoffSymbol> symbols;
};
/// DebugCodeViewSymbolTable (NB09, NB11): the source modules and the global symbols, which are
/// all its processing takes.
struct OmfLine {
  std::int16_t seg = 0;
  std::vector<std::int32_t> offsets;
  std::vector<std::uint16_t> lines;
};
struct OmfFile {
  std::string name;
  std::vector<std::int32_t> starts, ends;
  std::vector<OmfLine> lines;
};
struct OmfModule {
  std::vector<std::int16_t> segs;
  std::vector<OmfFile> files;
};
struct OmfSymbol {
  std::string name;
  std::int16_t section = 0;
  std::int32_t offset = 0;
};
struct OmfTable {
  std::vector<std::shared_ptr<const OmfModule>> modules;
  std::vector<std::shared_ptr<const std::vector<OmfSymbol>>> globals;
};
/// What Java throws that isn't an IOException (NegativeArraySizeException): the debug
/// directory goes, with nothing logged.
struct DebugRuntimeError : IoError {
  using IoError::IoError;
};


/// What DebugDirectoryParser leaves: the directories up to the first with no data, and of each
/// type the last one's.
struct DebugParse {
  std::vector<DebugDirectory> directories;
  std::optional<PdbInfo> pdb;
  std::optional<DebugMisc> misc;
  std::optional<CoffDebug> coff;
  std::optional<OmfTable> omf;
};

/// DebugDirectoryParser(reader, ptr, size, ...) over a file of `file_length` bytes (checkPointer's
/// bound): an IoError for Java's IOException, a DebugRuntimeError for what else it throws.
[[nodiscard]] DebugParse parse_directories(const BinaryReader& r, std::int64_t file_length, std::int64_t ptr, std::int32_t size);

}  // namespace debug
}  // namespace geryon::loaders::pe
