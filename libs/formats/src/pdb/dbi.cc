#include "geryon/formats/pdb/dbi.hh"

namespace geryon::formats::pdb {

namespace {

constexpr std::int32_t kDbiStream = 3;
constexpr std::uint32_t kNewHeaderSignature = 0xffffffff;
constexpr std::uint32_t kDbi41 = 930803, kDbi50 = 19960307, kDbi60 = 19970606, kDbi70 = 19990903, kDbi110 = 20091201;
constexpr std::uint32_t kScv600 = 0xeffe0000U + 19970605U, kScv1400 = 0xeffe0000U + 20140516U;
constexpr std::uint32_t kEcMagic = 0xeffeeffe;

/// SectionContribution400, 600 and 1400's deserialize.
SectionContribution contribution(PdbByteReader& r, int version) {
  SectionContribution c;
  c.section = r.unsigned_short();
  if (version == 400) {
    r.skip(2);
  } else {
    (void)r.bytes(2);
  }
  c.offset = r.int_value();
  c.length = r.int_value();
  c.characteristics = r.unsigned_int();
  c.module = r.unsigned_short();
  if (version == 400) {
    r.skip(2);
    return c;
  }
  r.align4();
  c.data_crc = r.unsigned_int();
  c.relocation_crc = r.unsigned_int();
  if (version == 1400) (void)r.unsigned_int();
  return c;
}

}  // namespace

std::unique_ptr<DebugInfo> DebugInfo::parse(const Pdb& pdb) {
  PdbByteReader probe = pdb.stream_reader(kDbiStream, 0, 8);
  if (probe.limit() == 0) return nullptr;
  auto owned = std::unique_ptr<DebugInfo>(new DebugInfo());
  DebugInfo& d = *owned;
  const std::uint32_t signature = probe.unsigned_int();
  const std::uint32_t version = probe.unsigned_int();
  if (signature == kNewHeaderSignature) {
    if (version != kDbi41 && version != kDbi50 && version != kDbi60 && version != kDbi70 && version != kDbi110) throw PdbError("Unknown DBI Version");
    d.is_new_ = true;
  } else {
    d.is_new_ = false;
  }
  // initialize(false): the whole stream, header then substreams.
  PdbByteReader r = pdb.stream_reader(kDbiStream);
  if (d.is_new_) {
    d.new_header(r);
    pdb.set_target_processor(machine_processor(d.machine_));  // ImageFileMachine's processor
  } else {
    d.old_header(r);
  }
  d.read_module_information(r);
  d.section_contributions(r);
  d.segment_map(r);
  d.file_information(r);
  if (d.is_new_) {
    if (d.type_server_map_length_ != 0) (void)r.sub_reader(d.type_server_map_length_);
    d.edit_and_continue(r);
    // DebugData.deserializeHeader: a stream number for each type, to the end.
    while (r.has_more()) d.debug_streams_.push_back(r.unsigned_short());
  }
  // The symbol records' check, the global and public hash headers, then the modules.
  d.global_symbols_ = std::make_unique<GlobalSymbolInformation>(pdb, d.global_stream_);
  d.public_symbols_ = std::make_unique<PublicSymbolInformation>(pdb, d.public_stream_);
  d.symbol_records_ = std::make_unique<SymbolRecords>(pdb, d);
  d.symbol_records_->initialize();
  d.global_symbols_->initialize();
  d.public_symbols_->initialize();
  d.module_objects_.reserve(d.modules_.size());
  for (const ModuleInformation& m : d.modules_) d.module_objects_.emplace_back(pdb, d, m);
  return owned;
}

void DebugInfo::new_header(PdbByteReader& r) {
  signature_ = r.unsigned_int();
  version_ = r.unsigned_int();
  age_ = r.unsigned_int();
  global_stream_ = r.unsigned_short();
  universal_version_ = r.unsigned_short();
  public_stream_ = r.unsigned_short();
  build_version_ = r.unsigned_short();
  symbol_records_stream_ = r.unsigned_short();
  release_build_version_ = r.unsigned_short();
  module_info_length_ = r.int_value();
  contributions_length_ = r.int_value();
  segment_map_length_ = r.int_value();
  file_info_length_ = r.int_value();
  type_server_map_length_ = r.int_value();
  mfc_type_server_ = r.unsigned_int();
  debug_header_length_ = r.int_value();
  ec_length_ = r.int_value();
  flags_ = r.unsigned_short();
  machine_ = r.unsigned_short();
  (void)r.unsigned_int();  // padReserve
}

void DebugInfo::old_header(PdbByteReader& r) {
  global_stream_ = r.unsigned_short();
  public_stream_ = r.unsigned_short();
  symbol_records_stream_ = r.unsigned_short();
  r.skip(2);
  module_info_length_ = r.int_value();
  contributions_length_ = r.int_value();
  segment_map_length_ = r.int_value();
  file_info_length_ = r.int_value();
}

void DebugInfo::read_module_information(PdbByteReader& r) {
  if (module_info_length_ == 0) return;
  PdbByteReader s = r.sub_reader(module_info_length_);
  while (s.has_more()) {
    // ModuleInformation.deserialize, ModuleInformation600 (or 500 for the old header).
    ModuleInformation m;
    (void)s.unsigned_int();  // modulePointer
    m.contribution = contribution(s, is_new_ ? 600 : 400);
    int bits = s.unsigned_short();
    m.written_since_open = (bits & 0x1) != 0;
    bits >>= 1;
    m.spare = bits & 0x7f;
    bits >>= 1;  // Java shifts by one again, not seven
    m.tsm_index = bits & 0xff;
    m.stream = s.unsigned_short();
    m.symbols_size = s.int_value();
    m.c11_lines_size = s.int_value();
    m.c13_lines_size = s.int_value();
    m.files_contributing = s.unsigned_short();
    s.align4();
    (void)s.bytes(4);  // the offsets array's place
    if (is_new_) {
      m.ec_symbolic_information = (m.spare & 0x1) != 0;
      m.spare >>= 1;
      m.source_file_name_index = s.unsigned_int();
      m.compiler_pdb_path_name_index = s.unsigned_int();
    }
    m.module_name = s.null_terminated_string();
    m.object_file_name = s.null_terminated_string();
    s.align4();
    modules_.push_back(std::move(m));
  }
}

void DebugInfo::section_contributions(PdbByteReader& r) {
  if (contributions_length_ == 0) return;
  PdbByteReader s = r.sub_reader(contributions_length_);
  const std::uint32_t version = s.unsigned_int();
  int form = 400;
  if (version == kScv1400) {
    form = 1400;
  } else if (version == kScv600) {
    form = 600;
  } else {
    s.reset();  // the version wasn't a field
  }
  while (s.has_more()) contributions_.push_back(contribution(s, form));
}

void DebugInfo::segment_map(PdbByteReader& r) {
  if (segment_map_length_ == 0) return;
  PdbByteReader s = r.sub_reader(segment_map_length_);
  const int count = s.unsigned_short();
  (void)s.unsigned_short();  // numSegLog
  while (s.has_more()) {
    SegmentMapDescription d;
    d.flags = s.unsigned_short();
    d.overlay = s.unsigned_short();
    d.group = s.unsigned_short();
    d.frame = s.unsigned_short();
    d.segment_name = s.unsigned_short();
    d.class_name = s.unsigned_short();
    d.offset = s.unsigned_int();
    d.length = s.unsigned_int();
    segment_map_.push_back(d);
  }
  if (count != static_cast<int>(segment_map_.size())) throw PdbError("numSegments != segmentMapList.size()");
}

void DebugInfo::file_information(PdbByteReader& r) {
  if (file_info_length_ == 0) return;
  PdbByteReader s = r.sub_reader(file_info_length_);
  const int count = s.unsigned_short();
  if (count != static_cast<int>(modules_.size())) throw PdbError("Corrupt numInformationModules");
  (void)s.unsigned_short();  // numRefs: the counts' total is used
  PdbByteReader indices = s.sub_reader(count * 2);
  PdbByteReader counts = s.sub_reader(count * 2);
  std::vector<int> per_module(static_cast<std::size_t>(count));
  int total = 0;
  for (int i = 0; i < count; ++i) {
    (void)indices.unsigned_short();
    per_module[static_cast<std::size_t>(i)] = counts.unsigned_short();
    total += per_module[static_cast<std::size_t>(i)];
  }
  PdbByteReader offsets_reader = s.sub_reader(total * 4);
  std::vector<std::int32_t> offsets(static_cast<std::size_t>(total));
  for (int i = 0; i < total; ++i) offsets[static_cast<std::size_t>(i)] = offsets_reader.int_value();
  PdbByteReader names = s.sub_reader(s.remaining());
  int ref = 0;
  for (int m = 0; m < count; ++m) {
    for (int f = 0; f < per_module[static_cast<std::size_t>(m)]; ++f) {
      const std::int32_t offset = offsets[static_cast<std::size_t>(ref + f)];
      names.set_index(offset);
      std::string name = is_new_ ? names.null_terminated_string() : names.byte_length_prefixed_string();
      ModuleInformation& module = modules_[static_cast<std::size_t>(m)];
      module.filenames.push_back(name);
      module.by_offset[offset] = std::move(name);
    }
    ref += per_module[static_cast<std::size_t>(m)];
  }
}

void DebugInfo::edit_and_continue(PdbByteReader& r) {
  if (ec_length_ == 0) return;
  PdbByteReader s = r.sub_reader(ec_length_);
  const std::uint32_t magic = s.unsigned_int();
  const std::int32_t version = s.int_value();
  if (magic != kEcMagic) return;
  if (version != 1 && version != 2) return;  // no hasher for others
  PdbByteReader buffer = s.sub_reader(s.int_value());
  const std::int32_t table = s.int_value();
  int real = 0;
  for (std::int32_t i = 0; i < table; ++i) {
    buffer.set_index(s.int_value());
    std::string name = buffer.null_terminated_string();
    if (!name.empty()) ++real;
    ec_names_.push_back(std::move(name));
  }
  const std::int32_t expected = s.int_value();
  if (real != expected) throw PdbError("Count mismatch: " + std::to_string(real) + " vs. " + std::to_string(expected));
}

std::int32_t DebugInfo::debug_stream(DebugType type) const {
  const auto i = static_cast<std::size_t>(type);
  return i < debug_streams_.size() ? debug_streams_[i] : kNilStream;
}

// DebugData.deserializeSectionHeaders and deserializeOMap catch the PdbException a short read
// throws, and give null.

std::optional<std::vector<ImageSectionHeader>> DebugInfo::image_section_headers(const Pdb& pdb, DebugType type) const {
  const std::int32_t number = debug_stream(type);
  if (number == kNilStream) return std::nullopt;
  PdbByteReader r = pdb.stream_reader(number);
  std::vector<ImageSectionHeader> out;
  while (r.has_more()) {
    if (r.remaining() < 40) return std::nullopt;  // "Not enough data for ImageSectionHeader"
    ImageSectionHeader h;
    PdbByteReader name = r.sub_reader(8);
    h.name = name.null_terminated_string();
    h.physical_address_or_virtual_size = r.unsigned_int();
    h.virtual_address = r.unsigned_int();
    h.raw_data_size = r.unsigned_int();
    h.raw_data_pointer = r.unsigned_int();
    h.relocations_pointer = r.unsigned_int();
    h.line_numbers_pointer = r.unsigned_int();
    h.num_relocations = r.unsigned_short();
    h.num_line_numbers = r.unsigned_short();
    h.characteristics = r.unsigned_int();
    out.push_back(std::move(h));
  }
  return out;
}

std::optional<std::map<std::uint32_t, std::uint32_t>> DebugInfo::omap_from_source(const Pdb& pdb) const {
  const std::int32_t number = debug_stream(DebugType::OmapFromSource);
  if (number == kNilStream) return std::nullopt;
  PdbByteReader r = pdb.stream_reader(number);
  std::map<std::uint32_t, std::uint32_t> out;
  try {
    while (r.has_more()) {
      const std::uint32_t from = r.unsigned_int();
      out[from] = r.unsigned_int();
    }
  } catch (const PdbError&) {
    return std::nullopt;
  }
  return out;
}

const ModuleInformation& DebugInfo::module_information(int number) const {
  if (number < 1 || number > num_modules()) throw PdbError("ModuleNumber out of range: " + std::to_string(number));
  return modules_[static_cast<std::size_t>(number - 1)];
}

const Module& DebugInfo::module(int number) const {
  if (number < 1 || number > static_cast<int>(module_objects_.size())) {
    throw PdbRuntimeError("IndexOutOfBoundsException", "Index " + std::to_string(number - 1) + " out of bounds for length " + std::to_string(module_objects_.size()));
  }
  return module_objects_[static_cast<std::size_t>(number - 1)];
}

MsSymbolIterator DebugInfo::symbol_iterator() const { return MsSymbolIterator(symbol_records_->pdb(), *symbol_records_, symbol_records_stream_, 0, INT32_MAX); }

}  // namespace geryon::formats::pdb
