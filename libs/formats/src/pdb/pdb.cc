#include "geryon/formats/pdb/pdb.hh"

#include <algorithm>

namespace geryon::formats::pdb {

namespace {

constexpr std::int32_t kDirectoryStream = 1;
constexpr std::int32_t kMinimalDebugInfo = 0x494e494d;
constexpr std::int32_t kNoTypeMerge = 0x4d544f4e;
constexpr std::uint32_t kStringTableMagic = 0xeffeeffe;

}  // namespace

std::int32_t NameTable::stream_of(const std::string& name) const {
  const auto it = by_name.find(name);
  return it != by_name.end() ? it->second : -1;
}

std::optional<std::string> NameTable::name_at(std::int32_t offset) const {
  const auto table = strings.find(stream_of("/names"));
  if (table == strings.end()) return std::nullopt;
  const auto it = table->second.find(offset);
  return it != table->second.end() ? std::optional(it->second) : std::nullopt;
}

std::unique_ptr<Pdb> Pdb::parse(ByteProvider provider) {
  auto pdb = std::unique_ptr<Pdb>(new Pdb());
  pdb->msf_ = Msf::parse(std::move(provider));
  // deserializeVersionNumber.
  const MsfStream* directory = pdb->msf_->stream(kDirectoryStream);
  if (directory == nullptr) throw IoError("Index 1 out of bounds for length " + std::to_string(pdb->msf_->num_streams()));
  if (directory->length < 4) throw PdbError("Directory Stream too short");
  PdbByteReader v(pdb->msf_->read(*directory, 0, 4));
  const std::int32_t version = v.int_value();
  switch (version) {
    case kVc2: pdb->class_ = 200; break;
    case kVc4:
    case kVc41:
    case kVc50:
    case kVc98:
    case kVc70Dep: pdb->class_ = 400; break;
    case kVc70:
    case kVc80:
    case kVc110:
    case kVc140: pdb->class_ = 700; break;
    default: throw PdbError("Unknown PDB Version: " + std::to_string(version));
  }
  // deserializeIdentifiersOnly.
  PdbByteReader r = pdb->stream_reader(kDirectoryStream);
  pdb->identifiers(r);
  return pdb;
}

void Pdb::identifiers(PdbByteReader& r) {
  version_ = r.int_value();
  signature_ = r.int_value();
  age_ = r.int_value();
  if (class_ == 700) guid_ = r.guid();
}

void Pdb::deserialize_directory() {
  PdbByteReader r = stream_reader(kDirectoryStream);
  identifiers(r);
  if (class_ == 200) return;
  name_table(r);
  // The parameters, up to a repeated or unknown one (kept), or VC110's.
  parameters_.clear();
  while (r.has_more()) {
    const std::int32_t p = r.int_value();
    if (std::ranges::find(parameters_, p) != parameters_.end()) break;
    parameters_.push_back(p);
    if (p == kVc110) {
      has_id_stream_ = true;
      break;
    }
    if (p == kMinimalDebugInfo) {
      minimal_debug_info_ = true;
    } else if (p == kNoTypeMerge) {
      no_type_merge_ = true;
    } else if (p == kVc140) {
      has_id_stream_ = true;
    } else {
      break;
    }
  }
}

void Pdb::name_table(PdbByteReader& r) {
  // NameTable.deserializeDirectory.
  const std::int32_t buffer_size = r.int_value();
  PdbByteReader buffer = r.sub_reader(buffer_size);
  const std::int32_t pairs = r.int_value();
  (void)r.int_value();  // the domain's size
  if (pairs > 0x100000) throw PdbError("Num Pairs too large.");
  if (pairs < 0) throw PdbError("Illegal negative value.");
  for (int list = 0; list < 2; ++list) {
    // DenseIntegerArray.parse: the present and deleted lists.
    const std::int32_t words = r.int_value();
    for (std::int32_t i = 0; i < words; ++i) (void)r.int_value();
  }
  names_ = NameTable();
  for (std::int32_t i = 0; i < pairs; ++i) {
    const std::int32_t offset = r.int_value();
    const std::int32_t stream = r.int_value();
    buffer.set_index(offset);
    const std::string name = buffer.null_terminated_string();
    names_.pairs.emplace_back(name, stream);
    names_.by_stream[stream] = name;
    names_.by_name[name] = stream;
  }
  // deserializeNameTableStreams: a string table version 1 behind the magic.
  for (const auto& [name, stream] : names_.pairs) {
    std::map<std::int32_t, std::string> by_offset;
    PdbByteReader s = stream_reader(stream);
    if (s.limit() >= 12) {
      const std::uint32_t magic = s.unsigned_int();
      const std::int32_t version = s.int_value();
      if (magic == kStringTableMagic && version == 1) {
        PdbByteReader strings = s.sub_reader(s.int_value());
        while (strings.has_more()) {
          const std::int32_t at = strings.index();
          by_offset[at] = strings.null_terminated_string();
        }
      }
    }
    names_.strings[stream] = std::move(by_offset);
  }
}

void Pdb::deserialize_type_streams() {
  tpi_ = TypeProgramInterface::parse(*this, RecordCategory::Type);
  // ItemProgramInterfaceParser.hackCheckNoNameForStream.
  const auto named = names_.by_stream.find(4);
  const bool no_name = named == names_.by_stream.end() || named->second.empty();
  if (has_id_stream_ || no_name) ipi_ = TypeProgramInterface::parse(*this, RecordCategory::Item);
}

MsTypePtr Pdb::type_record(RecordNumber number) const {
  if (number.number < 0) {
    // fixupTypeIndex.
    const std::int32_t fixed = number.number & INT32_MAX;
    number = number.category == RecordCategory::Type ? RecordNumber::item(fixed) : RecordNumber::type(fixed);
  }
  const TypeProgramInterface* stream = number.category == RecordCategory::Type ? tpi_.get() : ipi_.get();
  if (stream == nullptr) throw PdbRuntimeError("NullPointerException", "Cannot invoke \"TPI.getRandomAccessRecord(int)\" because the stream is null");
  return stream->record(number.number);
}

PdbByteReader Pdb::stream_reader(std::int32_t number, std::int32_t offset, std::int32_t count) const {
  // Msf.getStream is a list's get; MsfStream.read(offset, count) gives null, an empty reader, for a
  // count of none or less before it checks the offset.
  const MsfStream* s = msf_->stream(number);
  if (s == nullptr) throw PdbRuntimeError("IndexOutOfBoundsException", "Index " + std::to_string(number) + " out of bounds for length " + std::to_string(msf_->num_streams()));
  count = std::min(count, s->length - offset);
  if (count <= 0) return PdbByteReader();
  return PdbByteReader(msf_->read(*s, offset, count));
}

}  // namespace geryon::formats::pdb
