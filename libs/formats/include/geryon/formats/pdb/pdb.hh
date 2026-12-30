#pragma once

// AbstractPdb and its versions (Pdb200, Pdb400, Pdb700): the PDB stream's version, signature, age
// and GUID, the parameters after the name table, and NameTable with the string tables of the
// streams it names ("/names" the one the rest of the PDB uses).

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/pdb/msf.hh"
#include "geryon/formats/pdb/processor.hh"
#include "geryon/formats/pdb/types.hh"

namespace geryon::formats::pdb {

/// The PDB stream's version numbers (PdbParser.VC*_ID).
inline constexpr std::int32_t kVc2 = 19941610, kVc4 = 19950623, kVc41 = 19950814, kVc50 = 19960307, kVc98 = 19970604, kVc70Dep = 19990604,
                              kVc70 = 20000404, kVc80 = 20030901, kVc110 = 20091201, kVc140 = 20140508;

/// NameTable: the named streams, and each one's string table where it has the 0xeffeeffe header.
struct NameTable {
  std::vector<std::pair<std::string, std::int32_t>> pairs;  ///< name and stream number, in order
  std::map<std::string, std::int32_t> by_name;              ///< a later pair of a name wins
  std::map<std::int32_t, std::string> by_stream;
  std::map<std::int32_t, std::map<std::int32_t, std::string>> strings;  ///< by stream, by offset
  /// getStreamNumberFromName: -1 for none.
  [[nodiscard]] std::int32_t stream_of(const std::string& name) const;
  /// getNameStringFromOffset: "/names" at that offset.
  [[nodiscard]] std::optional<std::string> name_at(std::int32_t offset) const;
};

class Pdb {
 public:
  /// PdbParser.parse: the MSF, the version, its class's identifiers. A PdbError for an unknown
  /// version.
  [[nodiscard]] static std::unique_ptr<Pdb> parse(ByteProvider provider);

  /// deserializeDirectory: the PDB stream again with its name table and parameters.
  void deserialize_directory();
  /// deserializeSubstreams' type streams: the TPI, then the IPI where the PDB says it has one or
  /// the name table doesn't name stream 4. (The DBI is DebugInfo::parse.)
  void deserialize_type_streams();

  [[nodiscard]] const Msf& msf() const { return *msf_; }
  [[nodiscard]] std::int32_t version() const { return version_; }
  /// 200, 400 or 700: which of AbstractPdb's versions reads it.
  [[nodiscard]] int pdb_class() const { return class_; }
  [[nodiscard]] std::int32_t signature() const { return signature_; }
  [[nodiscard]] std::int32_t age() const { return age_; }
  [[nodiscard]] const std::optional<PdbByteReader::Guid>& guid() const { return guid_; }
  [[nodiscard]] const std::vector<std::int32_t>& parameters() const { return parameters_; }
  [[nodiscard]] bool has_id_stream() const { return has_id_stream_; }
  [[nodiscard]] bool minimal_debug_info() const { return minimal_debug_info_; }
  [[nodiscard]] bool no_type_merge() const { return no_type_merge_; }
  [[nodiscard]] const NameTable& names() const { return names_; }
  /// The TPI and IPI: none before deserialize_type_streams, or where there's none.
  [[nodiscard]] const TypeProgramInterface* tpi() const { return tpi_.get(); }
  [[nodiscard]] const TypeProgramInterface* ipi() const { return ipi_.get(); }
  /// getTypeRecord: a negative number switches between the TPI and the IPI (fixupTypeIndex); a
  /// PdbRuntimeError (NullPointerException) where that stream isn't there.
  [[nodiscard]] MsTypePtr type_record(RecordNumber number) const;
  /// getTypeRecord(number, T.class): none where the record isn't a T.
  template <class T>
  [[nodiscard]] std::shared_ptr<const T> type_record_as(RecordNumber number) const {
    return std::dynamic_pointer_cast<const T>(type_record(number));
  }

  /// getReaderForStreamNumber: the stream's bytes from `offset`, as many as there are up to `count`;
  /// none where that's none or less (a nil stream's length is -1). A stream number past the table is
  /// Java's IndexOutOfBoundsException (PdbRuntimeError).
  [[nodiscard]] PdbByteReader stream_reader(std::int32_t number, std::int32_t offset = 0, std::int32_t count = INT32_MAX) const;

  /// getTargetProcessor: Unknown until the DBI header or a COMPILE symbol sets it.
  [[nodiscard]] Processor target_processor() const { return target_processor_; }
  /// setTargetProcessor: only while it's Unknown. Parsing sets it through a const Pdb, as Java's
  /// readers do through theirs.
  void set_target_processor(Processor p) const {
    if (target_processor_ == Processor::Unknown) target_processor_ = p;
  }

 private:
  void identifiers(PdbByteReader& r);
  void name_table(PdbByteReader& r);

  std::unique_ptr<Msf> msf_;
  int class_ = 700;
  std::int32_t version_ = 0, signature_ = 0, age_ = 0;
  std::optional<PdbByteReader::Guid> guid_;
  std::vector<std::int32_t> parameters_;
  bool has_id_stream_ = false, minimal_debug_info_ = false, no_type_merge_ = false;
  NameTable names_;
  std::unique_ptr<TypeProgramInterface> tpi_, ipi_;
  mutable Processor target_processor_ = Processor::Unknown;
};

}  // namespace geryon::formats::pdb
