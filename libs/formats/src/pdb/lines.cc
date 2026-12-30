// A module's line information: C11Lines, the C13 sections (C13Section.parse and each kind's
// parse, toString and dump) and C13SectionIterator, and the Module methods that find them in the
// module's stream (getLineInformation, getC13SectionFilteredIterator and its getReader).

#include "geryon/formats/pdb/lines.hh"

#include <algorithm>

#include "emit.hh"
#include "geryon/formats/pdb/dbi.hh"
#include "geryon/formats/pdb/pdb.hh"

namespace geryon::formats::pdb {

namespace {

using emit::format;
using emit::u;

/// Java's int arithmetic, which wraps.
std::int32_t add(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }
std::int32_t sub(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) - static_cast<std::uint32_t>(b)); }
std::int32_t mul(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b)); }

/// PdbReaderUtils.dumpHead and dumpTail: the class name padded with dashes to 60 columns.
std::string dump_head(const std::string& name) { return name + std::string(60 - name.size(), '-') + "\n"; }
std::string dump_tail(const std::string& name) { return "End " + name + std::string(56 - name.size(), '-') + "\n"; }

/// NumericUtilities.convertBytesToString: two lower-case hex digits a byte, nothing between.
std::string hex_bytes(const std::vector<std::uint8_t>& bytes) {
  std::string out;
  for (const std::uint8_t b : bytes) out += format("%02x", b);
  return out;
}

C11LinesStartEnd parse_start_end(PdbByteReader& r) {
  C11LinesStartEnd se;
  se.start = r.unsigned_int();
  se.end = r.unsigned_int();
  return se;
}

}  // namespace

// --- C11Lines ------------------------------------------------------------------------------------

C11Lines C11Lines::parse(PdbByteReader& r) {
  C11Lines c;
  if (r.remaining() < 4) return c;
  c.num_files = r.unsigned_short();
  c.num_segments = r.unsigned_short();
  for (int i = 0; i < c.num_files; ++i) {
    const std::int32_t start = r.int_value();
    if (start < 0) throw PdbError("beyond our max integer limitation");
    c.base_src_files.push_back(start);
  }
  for (int i = 0; i < c.num_segments; ++i) c.start_end.push_back(parse_start_end(r));
  for (int i = 0; i < c.num_segments; ++i) c.segments.push_back(r.unsigned_short());
  // Each file's part from its start (setIndex: ignored outside the reader), then each segment's from
  // the start the file's part gives it.
  for (int i = 0; i < c.num_files; ++i) {
    r.set_index(c.base_src_files[static_cast<std::size_t>(i)]);
    const int segments = r.unsigned_short();
    c.per_file_num_segments.push_back(segments);
    r.skip(2);
    std::vector<std::int32_t> base_src_lines;
    for (int j = 0; j < segments; ++j) base_src_lines.push_back(r.int_value());
    std::vector<C11LinesStartEnd> start_ends;
    for (int j = 0; j < segments; ++j) start_ends.push_back(parse_start_end(r));
    c.per_file_start_ends.push_back(std::move(start_ends));
    c.file_names.push_back(r.null_terminated_string());
    std::vector<int> segment_numbers;
    std::vector<std::vector<std::uint32_t>> offsets;
    std::vector<std::vector<int>> line_numbers;
    for (int j = 0; j < segments; ++j) {
      r.set_index(base_src_lines[static_cast<std::size_t>(j)]);
      segment_numbers.push_back(r.unsigned_short());
      const int pairs = r.unsigned_short();
      std::vector<std::uint32_t> segment_offsets;
      for (int k = 0; k < pairs; ++k) segment_offsets.push_back(r.unsigned_int());
      offsets.push_back(std::move(segment_offsets));
      std::vector<int> segment_lines;
      for (int k = 0; k < pairs; ++k) segment_lines.push_back(r.unsigned_short());
      line_numbers.push_back(std::move(segment_lines));
    }
    c.per_file_base_src_lines.push_back(std::move(base_src_lines));
    c.per_file_segment_numbers.push_back(std::move(segment_numbers));
    c.per_file_per_segment_offsets.push_back(std::move(offsets));
    c.per_file_per_segment_line_numbers.push_back(std::move(line_numbers));
  }
  return c;
}

std::string C11Lines::str() const { return format("C11Lines: numFiles = %d, numSegs = %d", num_files, num_segments); }

std::string C11Lines::dump() const {
  // Java's string concatenation: decimal numbers, the unsigned ones as the longs it holds them in.
  const auto n = [](auto v) { return std::to_string(v); };
  std::string out = dump_head("C11Lines");
  out += "cFile: " + n(num_files) + " cSeg: " + n(num_segments) + "\n";
  for (int i = 0; i < num_files; ++i) out += "baseSrcFile[" + n(i) + "]: " + n(base_src_files[static_cast<std::size_t>(i)]) + "\n";
  for (int i = 0; i < num_segments; ++i) {
    const C11LinesStartEnd& se = start_end[static_cast<std::size_t>(i)];
    out += n(i) + ": start:" + n(se.start) + " end: " + n(se.end) + " seg: " + n(segments[static_cast<std::size_t>(i)]) + "\n";
  }
  for (std::size_t i = 0; i < static_cast<std::size_t>(num_files); ++i) {
    out += "  file[" + n(i) + "]: cSeg: " + n(per_file_num_segments[i]) + " name: " + file_names[i] + "\n";
    for (std::size_t j = 0; j < static_cast<std::size_t>(per_file_num_segments[i]); ++j) {
      const C11LinesStartEnd& se = per_file_start_ends[i][j];
      out += "  " + n(j) + ": baseSrcLn: " + n(per_file_base_src_lines[i][j]) + " start: " + n(se.start) + " end: " + n(se.end) + "\n";
    }
    const auto& offsets = per_file_per_segment_offsets[i];
    for (std::size_t j = 0; j < offsets.size(); ++j) {
      out += "  seg[" + n(j) + "]: Seg: " + n(per_file_segment_numbers[i][j]) + " cPair: " + n(offsets[j].size()) + "\n";
      for (std::size_t k = 0; k < offsets[j].size(); ++k) out += "  " + n(per_file_per_segment_line_numbers[i][j][k]) + ":" + n(offsets[j][k]) + "\n";
    }
  }
  return out + dump_tail("C11Lines");
}

// --- C13Type and C13Section ----------------------------------------------------------------------

C13Type c13_type(std::int32_t value) {
  // BY_VALUE has ALL at 0, so a masked 0 finds it; UNKNOWN's own value can't come out of the mask.
  const std::int32_t masked = value & 0x7fffffff;
  if (masked == 0) return C13Type::All;
  if (masked >= 0xf1 && masked <= 0xfd) return static_cast<C13Type>(masked);
  return C13Type::Unknown;
}

const char* c13_class_name(C13Type type) {
  switch (type) {
    case C13Type::Symbols: return "SymbolsC13Section";
    case C13Type::Lines: return "LinesC13Section";
    case C13Type::StringTable: return "StringTableC13Section";
    case C13Type::FileChecksums: return "FileChecksumsC13Section";
    case C13Type::FrameData: return "FrameDataC13Section";
    case C13Type::InlineeLines: return "InlineeLinesC13Section";
    case C13Type::CrossScopeImports: return "CrossScopeImportsC13Section";
    case C13Type::CrossScopeExports: return "CrossScopeExportsC13Section";
    case C13Type::IlLines: return "IlLinesC13Section";
    case C13Type::FuncMdTokenMap: return "FuncMdTokenMapC13Section";
    case C13Type::TypeMdTokenMap: return "TypeMdTokenMapC13Section";
    case C13Type::MergedAssemblyInput: return "MergedAssemblyInputC13Section";
    case C13Type::CoffSymbolRva: return "CoffSymbolRvaC13Section";
    case C13Type::Unknown:
    case C13Type::All: break;
  }
  return "UnknownC13Section";
}

std::string C13Section::dump() const {
  std::string out = dump_head(class_name());
  dump_internal(out);
  return out + dump_tail(class_name());
}

void UnimplementedC13Section::dump_internal(std::string& out) const {
  // PdbByteReader.dump() of the section's reader, never read from: its index is 0.
  const int limit = static_cast<int>(bytes_.size());
  out += "***NOT IMPLEMENTED***  Bytes follow...\n";
  out += format("limit: %d\nindex: 0\nfirst: 0\nlast: %d", limit, limit) + emit::bytes_dump(bytes_) + "\n";
}

// --- File checksums -------------------------------------------------------------------------------

const char* c13_checksum_type_name(int value) {
  switch (value) {
    case 0: return "NoneChecksumType";
    case 1: return "Md5ChecksumType";
    case 2: return "Sha1ChecksumType";
    case 3: return "Sha256ChecksumType";
    default: return "UnknownChecksumType";
  }
}

C13FileChecksum C13FileChecksum::parse(PdbByteReader& r) {
  C13FileChecksum c;
  c.offset_filename = r.unsigned_int();
  c.length = r.unsigned_byte();
  c.checksum_type_value = r.unsigned_byte();
  c.bytes = r.bytes(c.length);
  // align4 may step past the end, leaving fewer than none remaining.
  r.align4();
  return c;
}

std::string C13FileChecksum::str() const {
  return format("0x%08x, 0x%02x %s(%02x): ", offset_filename, u(length), c13_checksum_type_name(checksum_type_value), u(checksum_type_value)) +
         hex_bytes(bytes);
}

FileChecksumsC13Section::FileChecksumsC13Section(PdbByteReader& r, bool ignore) : C13Section(C13Type::FileChecksums, ignore) {
  while (r.remaining() >= 6) {
    const std::int32_t offset = r.index();
    checksums_.push_back(C13FileChecksum::parse(r));
    by_offset_[offset] = checksums_.size() - 1;
  }
}

const C13FileChecksum* FileChecksumsC13Section::file_checksum_by_offset(std::int32_t offset) const {
  const auto it = by_offset_.find(offset);
  return it == by_offset_.end() ? nullptr : &checksums_[it->second];
}

std::vector<std::int32_t> FileChecksumsC13Section::offsets() const {
  std::vector<std::int32_t> out;
  out.reserve(by_offset_.size());
  for (const auto& entry : by_offset_) out.push_back(entry.first);
  return out;
}

std::string FileChecksumsC13Section::str() const { return format("FileChecksumsC13Section: num checksums = %zu", checksums_.size()); }

void FileChecksumsC13Section::dump_internal(std::string& out) const {
  for (const C13FileChecksum& c : checksums_) out += c.str() + "\n";
}

// --- Lines ----------------------------------------------------------------------------------------

std::string C13ColumnRecord::str() const { return format("Start: 0x%04x, End: 0x%04x", u(offset_column_start), u(offset_column_end)); }

void C13LineRecord::dump(std::string& out, std::int64_t off_con) const {
  // Both unsigned 32-bit values in longs, so the address can pass 32 bits.
  const long long address = static_cast<long long>(offset) + off_con;
  const long long start = line_num_start();
  const char* kind = is_statement() ? "Statement" : "Expression";
  const std::string line_start = is_special_line() ? format("%06llx", start) : format("%lld", start);
  if (!column) {
    out += format("%s 0x%08llx %s", line_start.c_str(), address, kind);
  } else if (column->offset_column_end != 0) {
    // The start's number here even for a special line.
    out += format("%5lld:%5d-%5lld-%5d 0x%08llx %s", start, column->offset_column_start, start + delta_line_end(), column->offset_column_end, address, kind);
  } else {
    out += format("%s-%5d 0x%08llx %s", line_start.c_str(), column->offset_column_start, address, kind);
  }
}

C13FileRecord C13FileRecord::parse(PdbByteReader& r, bool has_column) {
  if (r.remaining() < 12) throw PdbError("Not enough data for FileRecord header");
  C13FileRecord f;
  f.file_id = r.unsigned_int();
  f.num_lines = r.unsigned_int();
  f.len_file_block = r.unsigned_int();
  // The block's length less its header (a long) against the records' size, which Java works out
  // from the count as an int: a count past 2^28 wraps (and its records then run short).
  const std::int64_t len_minus_header = static_cast<std::int64_t>(f.len_file_block) - 12;
  const auto count = static_cast<std::int32_t>(f.num_lines);
  const std::int32_t size_lines = mul(count, 8);
  const std::int32_t size_columns = mul(count, has_column ? 4 : 0);
  const std::int32_t size_required = add(size_lines, size_columns);
  if (len_minus_header != size_required) throw PdbError("Corrupt FileRecord");
  if (r.remaining() < size_required) throw PdbError("Not enough data for FileRecord records");
  // All the lines, then all the columns.
  PdbByteReader lines = r.sub_reader(size_lines);
  std::optional<PdbByteReader> columns;
  if (has_column) columns = r.sub_reader(size_columns);
  for (std::int64_t i = 0; i < f.num_lines; ++i) {
    C13LineRecord line;
    line.offset = lines.unsigned_int();
    line.bit_vals = lines.unsigned_int();
    if (columns) {
      C13ColumnRecord column;
      column.offset_column_start = columns->unsigned_short();
      column.offset_column_end = columns->unsigned_short();
      line.column = column;
    }
    f.line_records.push_back(line);
  }
  return f;
}

void C13FileRecord::dump(std::string& out, std::int64_t off_con) const {
  // getFileId's int: %06x shows a negative one's 32 bits.
  out += format("fileId: %06x, nLines: %u, lenFileBlock: %u\n", u(file_id_int()), num_lines, len_file_block);
  for (const C13LineRecord& line : line_records) {
    line.dump(out, off_con);
    out += "\n";
  }
}

AbstractLinesC13Section::AbstractLinesC13Section(C13Type type, PdbByteReader& r, bool ignore) : C13Section(type, ignore) {
  if (r.remaining() < 12) throw PdbError("Not enough data for header");
  off_con_ = r.unsigned_int();
  seg_con_ = r.unsigned_short();
  flags_ = r.unsigned_short();
  len_con_ = r.unsigned_int();
  while (r.has_more()) file_records_.push_back(C13FileRecord::parse(r, has_column()));
}

std::string AbstractLinesC13Section::str() const {
  // Formatter.parse meets the "%ld" before anything is formatted.
  throw PdbRuntimeError("UnknownFormatConversionException", "Conversion = 'l'");
}

void AbstractLinesC13Section::dump_internal(std::string& out) const {
  out += format("offCon: 0x%08x segCon: %d flags: 0x%08x lenCon: 0x%08x\n", off_con_, seg_con_, u(flags_), len_con_);
  for (const C13FileRecord& f : file_records_) f.dump(out, off_con_);
}

// --- Inlinee lines --------------------------------------------------------------------------------

std::string C13InlineeSourceLine::str() const {
  std::string out = format("0x%09x, 0x%06x, %d", inlinee, u(file_id), source_line_num);
  for (const std::int32_t id : extra_file_ids) out += format(" 0x%06x", u(id));
  return out;
}

InlineeLinesC13Section::InlineeLinesC13Section(PdbByteReader& r, bool ignore) : C13Section(C13Type::InlineeLines, ignore) {
  signature_ = r.int_value();
  // 0: InlineeSourceLine (12 bytes); 1: ExtendedInlineeSourceLine (16 and its extra files). Any
  // other signature has none, whatever follows.
  if (signature_ != 0 && signature_ != 1) return;
  const bool extended = signature_ == 1;
  while (r.remaining() >= (extended ? 16 : 12)) {
    C13InlineeSourceLine line;
    line.inlinee = r.unsigned_int();
    line.file_id = r.int_value();
    line.source_line_num = r.int_value();
    line.extended = extended;
    if (extended) {
      // The count is unsigned; the reads run out long before it would matter.
      const std::uint32_t extra = r.unsigned_int();
      for (std::uint32_t i = 0; i < extra; ++i) line.extra_file_ids.push_back(r.int_value());
    }
    lines_.push_back(std::move(line));
  }
}

std::string InlineeLinesC13Section::str() const { return format("InlineeLinesC13Section: num inlinee lines = %zu", lines_.size()); }

void InlineeLinesC13Section::dump_internal(std::string& out) const {
  out += format("Signature: 0x%03x\n", u(signature_));
  for (const C13InlineeSourceLine& line : lines_) out += line.str() + "\n";
}

// --- Cross-scope exports and imports --------------------------------------------------------------

std::string C13CrossScopeExport::str() const { return format("0x%08x, 0x%08x", local_id, global_id); }

CrossScopeExportsC13Section::CrossScopeExportsC13Section(PdbByteReader& r, bool ignore) : C13Section(C13Type::CrossScopeExports, ignore) {
  while (r.remaining() >= 8) {
    C13CrossScopeExport e;
    e.local_id = r.unsigned_int();
    e.global_id = r.unsigned_int();
    exports_.push_back(e);
  }
}

std::string CrossScopeExportsC13Section::str() const {
  return format("CrossScopeExportsC13Section: num cross-scope exports = %zu", exports_.size());
}

void CrossScopeExportsC13Section::dump_internal(std::string& out) const {
  for (const C13CrossScopeExport& e : exports_) out += e.str() + "\n";
}

std::string C13CrossScopeImport::str() const {
  std::string out = format("0x%08x, %5u", u(offset_object_file_path), num_cross_references);
  for (const std::uint32_t id : reference_ids) out += format(" 0x%08x", id);
  return out;
}

CrossScopeImportsC13Section::CrossScopeImportsC13Section(PdbByteReader& r, bool ignore) : C13Section(C13Type::CrossScopeImports, ignore) {
  while (r.remaining() >= 8) {
    C13CrossScopeImport i;
    i.offset_object_file_path = r.int_value();
    i.num_cross_references = r.unsigned_int();
    for (std::uint32_t n = 0; n < i.num_cross_references; ++n) i.reference_ids.push_back(r.unsigned_int());
    imports_.push_back(std::move(i));
  }
}

std::string CrossScopeImportsC13Section::str() const {
  return format("CrossScopeImportsC13Section: num cross-scope imports = %zu", imports_.size());
}

void CrossScopeImportsC13Section::dump_internal(std::string& out) const {
  for (const C13CrossScopeImport& i : imports_) out += i.str() + "\n";
}

// --- Parsing and iterating ------------------------------------------------------------------------

C13SectionPtr parse_c13_section(PdbByteReader& r) {
  const std::int32_t value = r.int_value();
  const bool ignore = c13_ignore(value);
  const C13Type type = c13_type(value);
  const std::int32_t length = r.int_value();
  PdbByteReader section = r.sub_reader(length);
  switch (type) {
    case C13Type::Lines: return std::make_shared<LinesC13Section>(section, ignore);
    case C13Type::IlLines: return std::make_shared<IlLinesC13Section>(section, ignore);
    case C13Type::FileChecksums: return std::make_shared<FileChecksumsC13Section>(section, ignore);
    case C13Type::InlineeLines: return std::make_shared<InlineeLinesC13Section>(section, ignore);
    case C13Type::CrossScopeImports: return std::make_shared<CrossScopeImportsC13Section>(section, ignore);
    case C13Type::CrossScopeExports: return std::make_shared<CrossScopeExportsC13Section>(section, ignore);
    default: return std::make_shared<UnimplementedC13Section>(type, ignore, section.bytes_remaining());
  }
}

C13SectionPtr C13SectionIterator::find_and_parse() {
  while (reader_.has_more()) {
    const int index = reader_.index();
    const std::int32_t value = reader_.int_value();
    const bool ignore = c13_ignore(value);
    const C13Type detected = c13_type(value);
    const std::int32_t length = reader_.int_value();
    // Every section's class is its type's, so Java's check of the parsed class always passes. (A
    // section of type 0 is detected as ALL, which only an ALL request takes.)
    if ((!ignore || process_ignore_) && (requested_ == C13Type::All || detected == requested_)) {
      reader_.set_index(index);
      return parse_c13_section(reader_);
    }
    // skip(length): a negative one goes back. At a section skipped before (in this call or an
    // earlier one), Java goes round the same way forever; back before the start, its next read is
    // "Needed data beyond max.".
    if (!skipped_.insert(index).second) return nullptr;
    if (length < 0 && reader_.index() + static_cast<std::int64_t>(length) < 0) throw PdbError("Needed data beyond max.");
    reader_.skip(length);
  }
  return nullptr;
}

bool C13SectionIterator::has_next() {
  if (current_ == nullptr) {
    // find: Msg.error and nothing.
    try {
      current_ = find_and_parse();
    } catch (const PdbError& e) {
      error_ = e.what();
      current_ = nullptr;
    }
  }
  return current_ != nullptr;
}

C13SectionPtr C13SectionIterator::next() {
  if (!has_next()) throw PdbRuntimeError("NoSuchElementException", "next() called with no more elements");
  C13SectionPtr out = std::move(current_);
  current_ = nullptr;
  return out;
}

C13SectionPtr C13SectionIterator::peek() {
  if (!has_next()) throw PdbRuntimeError("NoSuchElementException", "peek() called with no more elements");
  return current_;
}

// --- Module ---------------------------------------------------------------------------------------

std::optional<C11Lines> Module::line_information() const {
  const std::int32_t size = size_lines();
  if (size == 0) return std::nullopt;
  // getReaderForStreamNumber(stream, offsetLines, sizeLines), an IOException giving null. Its count
  // is the least of the size and the stream's length less the offset (Java's int arithmetic), and
  // none or less reads nothing before the offset is checked; a negative offset is then an
  // IOException.
  const MsfStream* stream = pdb_->msf().stream(stream_);
  if (stream != nullptr && offset_lines_ < 0) {
    if (std::min(size, sub(stream->length, offset_lines_)) > 0) return std::nullopt;
    PdbByteReader none;
    return C11Lines::parse(none);
  }
  try {
    PdbByteReader r = pdb_->stream_reader(stream_, offset_lines_, size);
    return C11Lines::parse(r);
  } catch (const IoError&) {
    return std::nullopt;
  }
}

PdbByteReader Module::c13_lines_reader() const {
  // getReader(offsetC13Lines, sizeC13Lines): the stream, past the offset, then a sub-reader of the
  // size (read from the stream where it's -1); the empty DUMMY for a nil stream, a size of 0, and a
  // PdbException or IOException on the way.
  if (stream_ == kNilStream) return {};
  try {
    PdbByteReader r = pdb_->stream_reader(stream_);
    // skip leaves a negative offset's index before the start, where every read is a PdbException
    // ("Needed data beyond max.").
    if (offset_c13_lines_ < 0) return {};
    r.skip(offset_c13_lines_);
    std::int32_t size = size_c13_lines();
    if (size == -1) size = r.int_value();
    if (size == 0) return {};
    return r.sub_reader(size);
  } catch (const PdbError&) {
    return {};
  } catch (const IoError&) {
    return {};
  }
}

C13SectionIterator Module::c13_section_iterator(C13Type type) const { return C13SectionIterator(c13_lines_reader(), type, true); }

}  // namespace geryon::formats::pdb
