#pragma once

// .NET's CLI metadata, as Ghidra's ghidra.app.util.bin.format.pe.cli reads it: the COR20
// header, the metadata root and its stream headers, the #Strings, #US, #GUID and #Blob heaps, and
// the #~ stream's tables, each row's columns as the table's constructor reads them.

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "geryon/changeset/value.hh"
#include "geryon/formats/pe/pe_header.hh"
#include "geryon/loaders/bytes.hh"

namespace geryon::loaders::pe {
using namespace formats::pe;  // NOLINT(google-build-using-namespace): the headers' reader, libs/formats'
}  // namespace geryon::loaders::pe

namespace geryon::loaders::pe::cli {

/// CliTypeTable's ids.
enum Table : int {
  Module = 0x00, TypeRef = 0x01, TypeDef = 0x02, Field = 0x04, MethodDef = 0x06, Param = 0x08, InterfaceImpl = 0x09, MemberRef = 0x0a,
  Constant = 0x0b, CustomAttribute = 0x0c, FieldMarshal = 0x0d, DeclSecurity = 0x0e, ClassLayout = 0x0f, FieldLayout = 0x10,
  StandAloneSig = 0x11, EventMap = 0x12, Event = 0x14, PropertyMap = 0x15, Property = 0x17, MethodSemantics = 0x18, MethodImpl = 0x19,
  ModuleRef = 0x1a, TypeSpec = 0x1b, ImplMap = 0x1c, FieldRVA = 0x1d, Assembly = 0x20, AssemblyProcessor = 0x21, AssemblyOS = 0x22,
  AssemblyRef = 0x23, AssemblyRefProcessor = 0x24, AssemblyRefOS = 0x25, File = 0x26, ExportedType = 0x27, ManifestResource = 0x28,
  NestedClass = 0x29, GenericParam = 0x2a, MethodSpec = 0x2b, GenericParamConstraint = 0x2c
};

/// CliTypeTable.toString: the table's name, or none for an id Ghidra has no table for.
[[nodiscard]] const char* table_name(int id);

/// A data directory inside the COR20 header (DefaultDataDirectory, or CliMetadataDirectory's).
struct Directory {
  std::int32_t rva = 0, size = 0;
};

/// CliStreamHeader: where its stream is from the root, how long it is, its name and how long
/// that is, padded to 4.
struct StreamHeader {
  std::int32_t offset = 0, size = 0;
  std::string name;
  int name_length = 0;
};

/// CliBlob: where it starts in the file, where its contents do and how many there are.
struct Blob {
  int index = 0;  ///< from the heap's start
  std::uint64_t blob_offset = 0, contents_offset = 0;
  int contents_size = 0;
  [[nodiscard]] int size_size() const { return static_cast<int>(contents_offset - blob_offset); }
  [[nodiscard]] int size() const { return size_size() + contents_size; }
};

/// A table of the #~ stream: where it is in the file and its rows' columns.
struct TableData {
  int id = 0;
  std::uint64_t offset = 0;
  int rows = 0;
  std::vector<std::vector<std::int64_t>> values;  ///< by row, then column (as Java holds them)
};

/// CliMetadataRoot with its streams.
struct Metadata {
  std::uint64_t file_offset = 0;
  std::int32_t rva = 0;
  std::int32_t signature = 0, reserved = 0, version_length = 0;
  std::int16_t major = 0, minor = 0, flags = 0, streams_count = 0;
  std::vector<StreamHeader> headers;  ///< in the LinkedHashMap's order, a later duplicate name in the first's place
  [[nodiscard]] const StreamHeader* header(const std::string& name) const;

  // #GUID, #Strings, #US and #Blob.
  int guids = 0;
  std::vector<int> string_indexes, string_sizes;
  std::vector<Blob> user_strings, blobs;  ///< those with contents, in heap order
  /// Where each of blobs starts in the #Blob structure, which leaves out the empty ones.
  std::vector<int> blob_components;
  std::string strings_heap;               ///< the #Strings bytes, for names

  // #~
  bool has_tables = false;
  std::uint8_t tables_major = 0, tables_minor = 0, heap_sizes = 0;
  std::uint64_t valid = 0, sorted = 0;
  std::map<int, int> row_counts;
  std::vector<TableData> tables;  ///< the present ones Ghidra knows, by id

  [[nodiscard]] int string_index_size() const { return (heap_sizes & 0x01) != 0 ? 4 : 2; }
  [[nodiscard]] int guid_index_size() const { return (heap_sizes & 0x02) != 0 ? 4 : 2; }
  [[nodiscard]] int blob_index_size() const { return (heap_sizes & 0x04) != 0 ? 4 : 2; }
  [[nodiscard]] int rows_of(int table) const;
  [[nodiscard]] int table_index_size(int table) const { return rows_of(table) >= (1 << 16) ? 4 : 2; }
  [[nodiscard]] int coded_index_size(int kind) const;
  [[nodiscard]] const TableData* table(int id) const;
  /// CliStreamStrings.getString: the string an index starts, to its terminator (or none).
  [[nodiscard]] std::optional<std::string> string_at(std::int64_t index) const;
  [[nodiscard]] const Blob* blob_at(std::int64_t index) const;
};

/// ImageCor20Header.
struct Cor20 {
  std::int32_t cb = 0;
  std::int16_t major = 0, minor = 0;
  Directory metadata;
  std::int32_t flags = 0, entry_point_token = 0;
  Directory resources, strong_name, code_manager, vtable_fixups, export_jumps, native_header;
  bool parsed = false;           ///< parse ran (Parse CLI headers) and the metadata parsed
  std::optional<Metadata> root;  ///< CliMetadataRoot, when the metadata directory parsed
};

/// COMDescriptorDataDirectory.parse at the header's file offset. IoError for what can't be read,
/// as Java's IOException ends the directory.
[[nodiscard]] Cor20 read_cor20(const ByteProvider& provider, const NtHeader& nt, std::uint64_t pointer, bool parse_cli);

// --- data types ------------------------------------------------------------------------------

/// Resolves a type_define's fields, giving the path it ended up at.
using Define = std::function<std::optional<std::string>(const changeset::Value::Object&)>;

/// A flags enum (CliFlags) or TypeCode (CliTypeCodeDataType), by name.
[[nodiscard]] std::optional<std::string> enum_type(const char* name, const Define& define);

/// ImageCor20Header.toDataType.
[[nodiscard]] std::optional<std::string> cor20_type(const Define& define);
/// CliMetadataRoot.toDataType, with its stream headers'.
[[nodiscard]] std::optional<std::string> root_type(const Metadata& m, const Define& define);
/// A stream's toDataType: #~, #Strings, #US, #GUID or #Blob.
[[nodiscard]] std::optional<std::string> stream_type(const Metadata& m, const StreamHeader& h, const Define& define);
/// The offset of a table within the #~ stream's structure (getTableOffset).
[[nodiscard]] std::optional<int> table_offset(const Metadata& m, int id);

}  // namespace geryon::loaders::pe::cli
