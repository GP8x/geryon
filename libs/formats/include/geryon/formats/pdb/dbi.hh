#pragma once

// PdbDebugInfo (the DBI stream): PdbNewDebugInfo's and PdbOldDebugInfo's headers, the module
// information, section contributions, segment map and file information substreams, the edit and
// continue names' checks, and DebugData's list of debug streams; then what initialize sets up
// after them: SymbolRecords (the symbol records stream and the modules' symbols), the global and
// public symbols' hash tables (GlobalSymbolInformation, PublicSymbolInformation), and a Module for
// each module, with MsSymbolIterator to walk a stream's symbols.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/pdb/lines.hh"
#include "geryon/formats/pdb/pdb.hh"
#include "geryon/formats/pdb/symbols.hh"

namespace geryon::formats::pdb {

/// SectionContribution (200, 400, 600 or 1400).
struct SectionContribution {
  std::int32_t section = 0;  ///< isect
  std::int32_t offset = 0;
  std::int32_t length = 0;
  std::int32_t module = 0;  ///< imod
  std::uint32_t characteristics = 0;
  std::uint32_t data_crc = 0, relocation_crc = 0;
};

/// ModuleInformation (500 or 600).
struct ModuleInformation {
  SectionContribution contribution;
  bool written_since_open = false, ec_symbolic_information = false;
  std::int32_t spare = 0, tsm_index = 0;
  std::int32_t stream = 0;           ///< streamNumberDebugInformation
  std::int32_t symbols_size = 0;     ///< sizeLocalSymbolsDebugInformation
  std::int32_t c11_lines_size = 0;   ///< sizeLineNumberDebugInformation
  std::int32_t c13_lines_size = 0;   ///< sizeC13StyleLineNumberInformation
  std::int32_t files_contributing = 0;
  std::uint32_t source_file_name_index = 0, compiler_pdb_path_name_index = 0;
  std::string module_name, object_file_name;
  std::vector<std::string> filenames;           ///< from the file information, in order
  std::map<std::int32_t, std::string> by_offset;  ///< getFilenameByOffset
};

/// SegmentMapDescription.
struct SegmentMapDescription {
  std::int32_t flags = 0, overlay = 0, group = 0, frame = 0, segment_name = 0, class_name = 0;
  std::uint32_t offset = 0, length = 0;
};

/// DebugData.DebugType: which debug stream each slot of the optional header names.
enum class DebugType : int { Fpo, Exception, Fixup, OmapToSource, OmapFromSource, SectionHeader, TokenRidMap, XData, PData, NewFpo, SectionHeaderOrig };

/// MsfStream.NIL_STREAM_NUMBER.
inline constexpr std::int32_t kNilStream = 0xffff;

/// ImageSectionHeader, as a debug stream holds it.
struct ImageSectionHeader {
  std::string name;
  std::uint32_t physical_address_or_virtual_size = 0;  ///< unionPAVS
  std::uint32_t virtual_address = 0, raw_data_size = 0, raw_data_pointer = 0, relocations_pointer = 0, line_numbers_pointer = 0;
  std::uint16_t num_relocations = 0, num_line_numbers = 0;
  std::uint32_t characteristics = 0;
};

class DebugInfo;
class SymbolRecords;

/// MsSymbolIterator: a stream's symbols one at a time, from an offset up to a length, each read
/// as it's reached (SymbolRecords.getRandomAccessRecord). A record that can't be read ends it.
class MsSymbolIterator {
 public:
  MsSymbolIterator(const Pdb& pdb, const SymbolRecords& records, std::int32_t stream, std::int32_t start, std::int32_t length);
  [[nodiscard]] bool has_next() const { return current_ != nullptr; }
  /// The symbol next() would return; Java's NoSuchElementException (PdbRuntimeError) at the end.
  [[nodiscard]] MsSymbolPtr peek() const;
  MsSymbolPtr next();
  /// getCurrentOffset: after next(), where the following record starts (Java moves it there
  /// before returning).
  [[nodiscard]] std::int64_t current_offset() const { return current_offset_; }
  /// initGet: back to the start.
  void init_get();
  /// initGetByOffset: from `offset` (its int value), whatever the stream.
  void init_get_by_offset(std::int64_t offset);
  [[nodiscard]] std::int32_t stream() const { return stream_; }

 private:
  void retrieve();
  const Pdb* pdb_;
  const SymbolRecords* records_;
  std::int32_t stream_, start_, length_;
  std::int32_t next_offset_ = 0;
  std::int64_t current_offset_ = 0;
  MsSymbolPtr current_;
};

/// SymbolRecords: reads symbols from the symbol records stream and the modules' streams.
class SymbolRecords {
 public:
  SymbolRecords(const Pdb& pdb, const DebugInfo& dbi) : pdb_(&pdb), dbi_(&dbi) {}
  [[nodiscard]] const Pdb& pdb() const { return *pdb_; }
  /// initialize (determineCvSigValues): the first module's stream starts with a CV signature of 1,
  /// 2, 4 or 0x10000 and up; a PdbError for another, or where there's none to read.
  void initialize() const;
  /// getSymbolsByOffset: the symbol records stream's records; none where its number is 0 or less.
  [[nodiscard]] SymbolsByOffset symbols_by_offset() const;
  /// getModuleSymbolsByOffset (module from 0): the records of its symbols' part, after the CV
  /// signature; none for a module without a stream.
  [[nodiscard]] SymbolsByOffset module_symbols_by_offset(int module) const;
  /// getCvSigLength: 4 for a signature of 1, 2 or 4, 0 for a nil stream; a PdbError for another.
  [[nodiscard]] int cv_sig_length(std::int32_t stream) const;
  /// SymLen: a symbol and its record's length with the length field.
  struct SymLen {
    MsSymbolPtr symbol;
    int length = 0;
  };
  /// getRandomAccessRecord: the record at `offset`, aligned from the record's own start (unlike
  /// parseLengthAndSymbol's); none where its length can't be read or the read fails. A PdbError
  /// where the record hasn't the two bytes of an id.
  [[nodiscard]] std::optional<SymLen> random_access_record(std::int32_t stream, std::int32_t offset) const;
  /// getRandomAccessRecordUsingModuleNumber (module from 1).
  [[nodiscard]] std::optional<SymLen> random_access_record_using_module_number(int module, std::int32_t offset) const;

 private:
  const Pdb* pdb_;
  const DebugInfo* dbi_;
};

/// SymbolHashRecord: a hash record's symbol offset (the stream's value plus one) and reference
/// count.
struct SymbolHashRecord {
  std::int64_t offset = 0;
  std::int32_t reference_count = 0;
};

/// AbstractSymbolInformation: the hash header (GSI70 behind a 0xffffffff signature, or the older
/// form with none) and what it locates.
class SymbolInformation {
 public:
  SymbolInformation(const Pdb& pdb, std::int32_t stream) : pdb_(&pdb), stream_(stream) {}
  virtual ~SymbolInformation() = default;
  SymbolInformation(const SymbolInformation&) = delete;
  SymbolInformation& operator=(const SymbolInformation&) = delete;

  /// getModifiedHashRecordSymbolOffsets: each hash record's offset less two, in the records' order
  /// (Java's TreeSet: by offset, then reference count, duplicates once).
  [[nodiscard]] std::vector<std::int64_t> modified_hash_record_symbol_offsets() const;
  /// getHashRecords: none where the stream can't be read there (IOException).
  [[nodiscard]] std::vector<SymbolHashRecord> hash_records() const;
  /// getHashBucketOffsets: the compressed buckets behind a bitmap (-1 for an empty one) in the GSI70
  /// form, plain ints in the older.
  [[nodiscard]] std::vector<std::int32_t> hash_bucket_offsets() const;
  [[nodiscard]] std::int32_t stream() const { return stream_; }
  [[nodiscard]] std::int32_t header_signature() const { return header_signature_; }
  [[nodiscard]] std::int32_t version() const { return version_; }
  [[nodiscard]] std::int32_t hash_records_offset() const { return hash_records_offset_; }
  [[nodiscard]] std::int32_t hash_records_length() const { return hash_records_length_; }
  [[nodiscard]] std::int32_t buckets_offset() const { return buckets_offset_; }
  [[nodiscard]] std::int32_t buckets_length() const { return buckets_length_; }

 protected:
  /// initializeValues: the bitmap's length and the record count by minimal debug information.
  void initialize_values();
  /// deserializeHashHeader.
  void hash_header();

  const Pdb* pdb_;
  std::int32_t stream_;
  std::int32_t symbol_hash_length_ = 0, symbol_hash_offset_ = 0, hash_header_length_ = 0;
  std::int32_t header_signature_ = 0, version_ = 0;
  std::int32_t hash_records_length_ = 0, buckets_length_ = 0, hash_records_offset_ = 0, buckets_offset_ = 0;
  std::int32_t num_hash_records_ = 0, num_extra_bytes_ = 0, hash_records_bitmap_length_ = 0;
};

/// GlobalSymbolInformation: the hash over the whole stream.
class GlobalSymbolInformation : public SymbolInformation {
 public:
  using SymbolInformation::SymbolInformation;
  /// initialize: Java's IndexOutOfBoundsException (PdbRuntimeError) for a stream past the table.
  void initialize();
};

/// PublicSymbolInformation: the publics' header, then the hash, the address map, the thunk map and
/// the section map.
class PublicSymbolInformation : public SymbolInformation {
 public:
  using SymbolInformation::SymbolInformation;
  /// initialize (deserializePubHeader, then the hash header).
  void initialize();
  /// getAddressMapSymbolOffsets: none where the stream can't be read there.
  [[nodiscard]] std::vector<std::int64_t> address_map_symbol_offsets() const;
  /// getThunkTargetOffsetsByTableOffset: Java never advances its count, so every target lands on
  /// the table's offset and the last one stays.
  [[nodiscard]] std::map<std::int32_t, std::int32_t> thunk_target_offsets_by_table_offset() const;
  /// getAbsoluteOffsetsBySectionNumber: a later section's entry wins.
  [[nodiscard]] std::map<std::int32_t, std::int32_t> absolute_offsets_by_section_number() const;
  [[nodiscard]] std::int32_t num_thunks() const { return num_thunks_; }
  [[nodiscard]] std::int32_t thunk_size() const { return thunk_size_; }
  [[nodiscard]] std::int32_t thunk_table_section() const { return thunk_table_section_; }
  [[nodiscard]] std::int32_t thunk_table_offset() const { return thunk_table_offset_; }
  [[nodiscard]] std::int32_t thunk_table_length() const { return thunk_table_length_; }
  [[nodiscard]] std::int32_t num_sections() const { return num_sections_; }

 private:
  std::int32_t address_map_length_ = 0, num_thunks_ = 0, thunk_size_ = 0, thunk_table_section_ = 0, thunk_table_offset_ = 0, num_sections_ = 0;
  std::int32_t thunk_map_length_ = 0, thunk_table_length_ = 0, section_map_length_ = 0;
  std::int32_t address_map_offset_ = 0, thunk_map_offset_ = 0, section_map_offset_ = 0;
};

/// Module: one module's stream and where its parts lie (precalculateStreamLocations).
class Module {
 public:
  /// Java's IndexOutOfBoundsException (PdbRuntimeError) for a stream past the table.
  Module(const Pdb& pdb, const DebugInfo& dbi, const ModuleInformation& information);
  [[nodiscard]] const ModuleInformation& information() const { return *information_; }
  [[nodiscard]] std::int32_t stream() const { return stream_; }
  /// getSymbolIterator: after the CV signature, up to the symbols' size; a PdbError where the
  /// signature isn't one getCvSigLength knows.
  [[nodiscard]] MsSymbolIterator symbol_iterator() const;
  [[nodiscard]] std::int32_t offset_lines() const { return offset_lines_; }
  [[nodiscard]] std::int32_t offset_c13_lines() const { return offset_c13_lines_; }
  [[nodiscard]] std::int32_t offset_global_refs() const { return offset_global_refs_; }
  [[nodiscard]] std::int32_t size_global_refs() const { return size_global_refs_; }
  /// sizeLines and sizeC13Lines: the module information's, 0 for a module without a stream.
  [[nodiscard]] std::int32_t size_lines() const { return stream_ == kNilStream ? 0 : information_->c11_lines_size; }
  [[nodiscard]] std::int32_t size_c13_lines() const { return stream_ == kNilStream ? 0 : information_->c13_lines_size; }
  /// getLineInformation: none where there's no C11 part or the stream can't be read there
  /// (IOException); a PdbError where the part runs short. (lines.cc, as the two below.)
  [[nodiscard]] std::optional<C11Lines> line_information() const;
  /// getC13SectionFilteredIterator (getC13SectionIterator for All): the C13 part's sections of that
  /// type, those marked ignore too. Nothing where there's no C13 part or it can't be read.
  [[nodiscard]] C13SectionIterator c13_section_iterator(C13Type type = C13Type::All) const;
  /// getReader for the C13 part (getC13LinesReader); empty where getReader gives DUMMY.
  [[nodiscard]] PdbByteReader c13_lines_reader() const;

 private:
  const Pdb* pdb_;
  const DebugInfo* dbi_;
  const ModuleInformation* information_;
  std::int32_t stream_ = 0;
  std::int32_t offset_lines_ = 0, offset_c13_lines_ = 0, offset_global_refs_ = 0, size_global_refs_ = 0;
};

class DebugInfo {
 public:
  /// PdbDebugInfoParser.parse and initialize(false): none where the DBI stream is empty. A PdbError
  /// for an unknown version of the new header, and what each substream's checks and the symbol
  /// parts' initialization throw. The new header sets the PDB's target processor.
  [[nodiscard]] static std::unique_ptr<DebugInfo> parse(const Pdb& pdb);
  DebugInfo(const DebugInfo&) = delete;
  DebugInfo& operator=(const DebugInfo&) = delete;

  [[nodiscard]] bool is_new() const { return is_new_; }
  [[nodiscard]] std::uint32_t version() const { return version_; }
  [[nodiscard]] std::uint32_t age() const { return age_; }
  [[nodiscard]] std::int32_t global_symbols_stream() const { return global_stream_; }
  [[nodiscard]] std::int32_t public_symbols_stream() const { return public_stream_; }
  [[nodiscard]] std::int32_t symbol_records_stream() const { return symbol_records_stream_; }
  [[nodiscard]] std::int32_t machine() const { return machine_; }  ///< IMAGE_FILE_MACHINE; 0 for the old header
  [[nodiscard]] std::int32_t flags() const { return flags_; }
  [[nodiscard]] const std::vector<ModuleInformation>& modules() const { return modules_; }
  [[nodiscard]] const std::vector<SectionContribution>& contributions() const { return contributions_; }
  [[nodiscard]] const std::vector<SegmentMapDescription>& segment_map() const { return segment_map_; }
  [[nodiscard]] const std::vector<std::string>& edit_and_continue_names() const { return ec_names_; }
  /// getDebugStream: NIL (0xffff) where the header has no slot for it.
  [[nodiscard]] std::int32_t debug_stream(DebugType type) const;
  /// DebugData.getImageSectionHeaders (SectionHeader) and getImageSectionHeadersOrig
  /// (SectionHeaderOrig): none where there's no such stream, or where a header in it runs short.
  [[nodiscard]] std::optional<std::vector<ImageSectionHeader>> image_section_headers(const Pdb& pdb, DebugType type) const;
  /// DebugData.getOmapFromSource: none where there's no such stream, or it runs short.
  [[nodiscard]] std::optional<std::map<std::uint32_t, std::uint32_t>> omap_from_source(const Pdb& pdb) const;

  [[nodiscard]] const SymbolRecords& symbol_records() const { return *symbol_records_; }
  [[nodiscard]] const GlobalSymbolInformation& global_symbol_information() const { return *global_symbols_; }
  [[nodiscard]] const PublicSymbolInformation& public_symbol_information() const { return *public_symbols_; }
  [[nodiscard]] int num_modules() const { return static_cast<int>(modules_.size()); }
  /// getModuleInformation (from 1): a PdbError past them.
  [[nodiscard]] const ModuleInformation& module_information(int number) const;
  /// getModule (from 1): Java's IndexOutOfBoundsException past them.
  [[nodiscard]] const Module& module(int number) const;
  /// getSymbolIterator(): the symbol records stream, all of it.
  [[nodiscard]] MsSymbolIterator symbol_iterator() const;
  /// getSymbolIterator(module), from 1.
  [[nodiscard]] MsSymbolIterator symbol_iterator(int module) const { return this->module(module).symbol_iterator(); }

 private:
  DebugInfo() = default;
  void new_header(PdbByteReader& r);
  void old_header(PdbByteReader& r);
  void read_module_information(PdbByteReader& r);
  void section_contributions(PdbByteReader& r);
  void segment_map(PdbByteReader& r);
  void file_information(PdbByteReader& r);
  void edit_and_continue(PdbByteReader& r);

  bool is_new_ = true;
  std::uint32_t signature_ = 0, version_ = 0, age_ = 0;
  std::int32_t global_stream_ = 0, public_stream_ = 0, symbol_records_stream_ = 0;
  std::int32_t universal_version_ = 0, build_version_ = 0, release_build_version_ = 0;
  std::int32_t module_info_length_ = 0, contributions_length_ = 0, segment_map_length_ = 0, file_info_length_ = 0;
  std::int32_t type_server_map_length_ = 0, debug_header_length_ = 0, ec_length_ = 0;
  std::uint32_t mfc_type_server_ = 0;
  std::int32_t flags_ = 0, machine_ = 0;
  std::vector<ModuleInformation> modules_;
  std::vector<SectionContribution> contributions_;
  std::vector<SegmentMapDescription> segment_map_;
  std::vector<std::string> ec_names_;
  std::vector<std::int32_t> debug_streams_;
  std::unique_ptr<SymbolRecords> symbol_records_;
  std::unique_ptr<GlobalSymbolInformation> global_symbols_;
  std::unique_ptr<PublicSymbolInformation> public_symbols_;
  std::vector<Module> module_objects_;
};

}  // namespace geryon::formats::pdb
