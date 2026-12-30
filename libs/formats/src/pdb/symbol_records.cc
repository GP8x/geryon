// SymbolRecords, MsSymbolIterator, Module and the symbols' hash tables (AbstractSymbolInformation,
// GlobalSymbolInformation, PublicSymbolInformation).

#include <set>

#include "geryon/formats/pdb/dbi.hh"

namespace geryon::formats::pdb {

namespace {

// Java's int arithmetic, which wraps.
std::int32_t add(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }
std::int32_t sub(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) - static_cast<std::uint32_t>(b)); }
std::int32_t mul(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b)); }

/// Msf.getStream: a list's get, Java's IndexOutOfBoundsException past it.
const MsfStream& stream_of(const Pdb& pdb, std::int32_t number) {
  const MsfStream* s = pdb.msf().stream(number);
  if (s == nullptr) throw PdbRuntimeError("IndexOutOfBoundsException", "Index " + std::to_string(number) + " out of bounds for length " + std::to_string(pdb.msf().num_streams()));
  return *s;
}

/// SymbolHashRecord.compareTo: by offset, then reference count. (Java casts each difference to an
/// int, which only disagrees with this for values 2^31 or more apart, where its order isn't one.)
struct HashRecordOrder {
  bool operator()(const SymbolHashRecord& a, const SymbolHashRecord& b) const {
    if (a.offset != b.offset) return a.offset < b.offset;
    return a.reference_count < b.reference_count;
  }
};

}  // namespace

// --- MsSymbolIterator ----------------------------------------------------------------------------

MsSymbolIterator::MsSymbolIterator(const Pdb& pdb, const SymbolRecords& records, std::int32_t stream, std::int32_t start, std::int32_t length)
    : pdb_(&pdb), records_(&records), stream_(stream), start_(start), length_(length) {
  if (stream_ != kNilStream) init_get();
}

MsSymbolPtr MsSymbolIterator::peek() const {
  if (!current_) throw PdbRuntimeError("NoSuchElementException", "");
  return current_;
}

MsSymbolPtr MsSymbolIterator::next() {
  if (!current_) throw PdbRuntimeError("NoSuchElementException", "");
  MsSymbolPtr offer = current_;
  current_offset_ = next_offset_;
  retrieve();
  return offer;
}

void MsSymbolIterator::retrieve() {
  current_ = nullptr;
  if (stream_ == kNilStream || next_offset_ >= length_) return;
  try {
    const std::optional<SymbolRecords::SymLen> got = records_->random_access_record(stream_, next_offset_);
    if (got) {
      next_offset_ = add(next_offset_, got->length);
      current_ = got->symbol;
    }
  } catch (const PdbError&) {
    current_ = nullptr;
  }
}

void MsSymbolIterator::init_get() {
  if (stream_ == kNilStream) return;
  next_offset_ = start_;
  current_offset_ = next_offset_;
  retrieve();
}

void MsSymbolIterator::init_get_by_offset(std::int64_t offset) {
  next_offset_ = static_cast<std::int32_t>(offset);  // Long.intValue
  current_offset_ = next_offset_;
  retrieve();
}

// --- SymbolRecords -------------------------------------------------------------------------------

void SymbolRecords::initialize() const {
  if (dbi_->modules().empty()) return;
  const std::int32_t stream = dbi_->modules().front().stream;
  if (stream == kNilStream) return;
  PdbByteReader r = pdb_->stream_reader(stream);
  const std::int32_t signature = r.int_value();
  if (signature != 1 && signature != 2 && signature != 4 && signature < 0x10000) {
    throw PdbError("Invalid module CV signature in stream " + std::to_string(stream));
  }
}

SymbolsByOffset SymbolRecords::symbols_by_offset() const {
  const std::int32_t stream = dbi_->symbol_records_stream();
  if (stream <= 0) return {};
  PdbByteReader r = pdb_->stream_reader(stream);
  return deserialize_symbol_records(*pdb_, r);
}

SymbolsByOffset SymbolRecords::module_symbols_by_offset(int module) const {
  if (module < 0 || module >= dbi_->num_modules()) {
    throw PdbRuntimeError("IndexOutOfBoundsException", "Index " + std::to_string(module) + " out of bounds for length " + std::to_string(dbi_->num_modules()));
  }
  const ModuleInformation& m = dbi_->modules()[static_cast<std::size_t>(module)];
  if (m.stream == kNilStream) return {};
  PdbByteReader r = pdb_->stream_reader(m.stream);
  PdbByteReader symbols = r.sub_reader(m.symbols_size);
  symbols.skip(cv_sig_length(m.stream));
  return deserialize_symbol_records(*pdb_, symbols);
}

int SymbolRecords::cv_sig_length(std::int32_t stream) const {
  if (stream == kNilStream) return 0;
  PdbByteReader r;
  try {
    r = pdb_->stream_reader(stream, 0, 4);
  } catch (const IoError&) {
    throw PdbError("PDB Error: Not enough data to read CvSigLength");
  }
  const std::int32_t signature = r.int_value();
  if (signature == 1 || signature == 2 || signature == 4) return 4;
  throw PdbError("PDB Error: Bad CvSigLength state");
}

std::optional<SymbolRecords::SymLen> SymbolRecords::random_access_record(std::int32_t stream, std::int32_t offset) const {
  try {
    PdbByteReader r = pdb_->stream_reader(stream, offset, 2);
    int length = 0;
    try {
      length = r.unsigned_short();
    } catch (const PdbError&) {
      return std::nullopt;
    }
    // The record's own reader, its alignment marker at 0.
    PdbByteReader record = pdb_->stream_reader(stream, add(offset, 2), length);
    return SymLen{parse_symbol(*pdb_, record), length + 2};
  } catch (const IoError&) {
    return std::nullopt;
  }
}

std::optional<SymbolRecords::SymLen> SymbolRecords::random_access_record_using_module_number(int module, std::int32_t offset) const {
  const std::int32_t stream = dbi_->module_information(module).stream;
  if (stream == kNilStream) return std::nullopt;
  return random_access_record(stream, offset);
}

// --- Module --------------------------------------------------------------------------------------

Module::Module(const Pdb& pdb, const DebugInfo& dbi, const ModuleInformation& information) : pdb_(&pdb), dbi_(&dbi), information_(&information) {
  // precalculateStreamLocations.
  stream_ = information.stream;
  if (stream_ == kNilStream) return;
  const std::int32_t length = stream_of(pdb, stream_).length;
  offset_lines_ = information.symbols_size;
  offset_c13_lines_ = add(offset_lines_, information.c11_lines_size);
  offset_global_refs_ = add(offset_c13_lines_, information.c13_lines_size);
  size_global_refs_ = sub(length, offset_global_refs_);
}

MsSymbolIterator Module::symbol_iterator() const {
  const int start = dbi_->symbol_records().cv_sig_length(stream_);
  return MsSymbolIterator(*pdb_, dbi_->symbol_records(), stream_, start, information_->symbols_size);
}

// --- AbstractSymbolInformation -------------------------------------------------------------------

void SymbolInformation::initialize_values() {
  if (pdb_->minimal_debug_info()) {
    hash_records_bitmap_length_ = 0x8000;
    num_extra_bytes_ = 0;
    num_hash_records_ = 0x3ffff;
  } else {
    hash_records_bitmap_length_ = 0x200;
    num_extra_bytes_ = 4;
    num_hash_records_ = 0x1000;
  }
}

void SymbolInformation::hash_header() {
  PdbByteReader r = pdb_->stream_reader(stream_, symbol_hash_offset_, 16);
  header_signature_ = r.int_value();
  if (header_signature_ == -1) {
    // GSI70: a version and the two lengths after the signature.
    hash_header_length_ = 16;
    version_ = r.int_value();
    hash_records_length_ = r.int_value();
    buckets_length_ = r.int_value();
    hash_records_offset_ = add(symbol_hash_offset_, r.index());
    buckets_offset_ = add(hash_records_offset_, hash_records_length_);
  } else {
    // No header: the buckets are the hash's last 4 * (count + 1) bytes.
    hash_header_length_ = 0;
    r.reset();
    buckets_length_ = 4 * (num_hash_records_ + 1);
    if (symbol_hash_length_ < buckets_length_) throw PdbError("Not enough data for symbol hash buckets.");
    hash_records_length_ = symbol_hash_length_ - buckets_length_;
    hash_records_offset_ = symbol_hash_offset_;
    buckets_offset_ = add(hash_records_offset_, hash_records_length_);
  }
}

std::vector<SymbolHashRecord> SymbolInformation::hash_records() const {
  PdbByteReader r;
  try {
    r = pdb_->stream_reader(stream_, hash_records_offset_, hash_records_length_);
  } catch (const IoError&) {
    return {};
  }
  std::set<SymbolHashRecord, HashRecordOrder> records;
  while (r.has_more()) {
    SymbolHashRecord h;
    h.offset = static_cast<std::int64_t>(r.unsigned_int()) + 1;
    h.reference_count = r.int_value();
    records.insert(h);
  }
  return {records.begin(), records.end()};
}

std::vector<std::int64_t> SymbolInformation::modified_hash_record_symbol_offsets() const {
  std::vector<std::int64_t> out;
  for (const SymbolHashRecord& h : hash_records()) out.push_back(h.offset - 2);
  return out;
}

std::vector<std::int32_t> SymbolInformation::hash_bucket_offsets() const {
  PdbByteReader r;
  try {
    r = pdb_->stream_reader(stream_, buckets_offset_, buckets_length_);
  } catch (const IoError&) {
    return {};
  }
  std::vector<std::int32_t> out;
  if (header_signature_ != -1) {
    while (r.has_more()) out.push_back(r.int_value());
    return out;
  }
  // deserializedCompressedHashBuckets: a bit for each bucket, an offset for each set one.
  PdbByteReader bits = r.sub_reader(hash_records_bitmap_length_);
  (void)r.sub_reader(num_extra_bytes_);
  while (bits.has_more() && r.has_more()) {
    std::uint32_t v = bits.unsigned_int();
    for (int bit = 0; bit < 32 && r.has_more(); ++bit) {
      out.push_back((v & 1) != 0 ? r.int_value() : -1);
      v >>= 1;
    }
  }
  if (r.has_more()) throw PdbError("Compressed GSI Hash Buckets corrupt");
  while (bits.has_more()) {
    if (bits.unsigned_int() != 0) throw PdbError("Compressed GSI Hash Buckets corrupt");
  }
  return out;
}

void GlobalSymbolInformation::initialize() {
  initialize_values();
  symbol_hash_offset_ = 0;
  symbol_hash_length_ = stream_of(*pdb_, stream_).length;
  hash_header();
}

// --- PublicSymbolInformation ---------------------------------------------------------------------

void PublicSymbolInformation::initialize() {
  initialize_values();
  const std::int32_t stream_length = stream_of(*pdb_, stream_).length;
  PdbByteReader r = pdb_->stream_reader(stream_, 0, 28);
  symbol_hash_length_ = r.int_value();
  address_map_length_ = r.int_value();
  const std::uint32_t thunks = r.unsigned_int();
  if (thunks > INT32_MAX) throw PdbError("Cannot support large unsigned integer num thunks");
  num_thunks_ = static_cast<std::int32_t>(thunks);
  thunk_size_ = r.int_value();
  thunk_table_section_ = r.unsigned_short();
  r.skip(2);
  thunk_table_offset_ = r.int_value();
  num_sections_ = static_cast<std::int32_t>(r.unsigned_int());
  // Java multiplies as ints, so its checks of the products against Integer.MAX_VALUE never fail.
  thunk_map_length_ = mul(4, num_thunks_);
  thunk_table_length_ = mul(thunk_size_, num_thunks_);
  symbol_hash_offset_ = 28;
  address_map_offset_ = add(symbol_hash_offset_, symbol_hash_length_);
  thunk_map_offset_ = add(address_map_offset_, address_map_length_);
  section_map_offset_ = add(thunk_map_offset_, thunk_map_length_);
  section_map_length_ = sub(stream_length, section_map_offset_);
  if (section_map_length_ % 8 != 0) throw PdbError("sectionMapLength size not multiple of 8");
  num_sections_ = section_map_length_ / 8;
  hash_header();
}

std::vector<std::int64_t> PublicSymbolInformation::address_map_symbol_offsets() const {
  PdbByteReader r;
  try {
    r = pdb_->stream_reader(stream_, address_map_offset_, address_map_length_);
  } catch (const IoError&) {
    return {};
  }
  std::vector<std::int64_t> out;
  while (r.has_more()) out.push_back(r.int_value());
  return out;
}

std::map<std::int32_t, std::int32_t> PublicSymbolInformation::thunk_target_offsets_by_table_offset() const {
  PdbByteReader r;
  try {
    r = pdb_->stream_reader(stream_, thunk_map_offset_, thunk_map_length_);
  } catch (const IoError&) {
    return {};
  }
  std::map<std::int32_t, std::int32_t> out;
  const std::int32_t count = 0;  // never advanced
  while (r.has_more()) {
    const std::int32_t target = r.int_value();
    out[add(mul(count, thunk_size_), thunk_table_offset_)] = target;
  }
  return out;
}

std::map<std::int32_t, std::int32_t> PublicSymbolInformation::absolute_offsets_by_section_number() const {
  PdbByteReader r;
  try {
    r = pdb_->stream_reader(stream_, section_map_offset_, section_map_length_);
  } catch (const IoError&) {
    return {};
  }
  std::map<std::int32_t, std::int32_t> out;
  while (r.has_more()) {
    const std::int32_t offset = r.int_value();
    const std::int32_t section = r.unsigned_short();
    r.skip(2);
    out[section] = offset;
  }
  return out;
}

}  // namespace geryon::formats::pdb
