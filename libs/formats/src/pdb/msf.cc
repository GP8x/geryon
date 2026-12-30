#include "geryon/formats/pdb/msf.hh"

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "geryon/program/data.hh"

namespace geryon::formats::pdb {

namespace {

constexpr std::string_view kMsf200 = "Microsoft C/C++ program database 2.00\r\n\x1aJG";
constexpr std::string_view kMsf700 = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS";

std::string hex_upper(std::uint32_t v) {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%08X", v);
  return buf;
}

}  // namespace

// --- PdbByteReader --------------------------------------------------------------------------------

void PdbByteReader::check(int needed) const {
  if (needed < 0) throw PdbError("Illegal negative.");
  if (INT32_MAX - index_ < needed) throw PdbError("Needed data beyond max.");
  if (index_ + needed > limit()) throw PdbError("Needed data is not available.");
}

std::uint8_t PdbByteReader::unsigned_byte() {
  check(1);
  return bytes_[static_cast<std::size_t>(index_++)];
}

std::uint16_t PdbByteReader::unsigned_short() {
  check(2);
  const auto i = static_cast<std::size_t>(index_);
  index_ += 2;
  return static_cast<std::uint16_t>(bytes_[i] | (bytes_[i + 1] << 8));
}

std::int16_t PdbByteReader::short_value() { return static_cast<std::int16_t>(unsigned_short()); }

std::uint32_t PdbByteReader::unsigned_int() {
  check(4);
  const auto i = static_cast<std::size_t>(index_);
  index_ += 4;
  std::uint32_t v = 0;
  for (int b = 3; b >= 0; --b) v = (v << 8) | bytes_[i + static_cast<std::size_t>(b)];
  return v;
}

std::int32_t PdbByteReader::int_value() { return static_cast<std::int32_t>(unsigned_int()); }

std::uint64_t PdbByteReader::unsigned_long() {
  check(8);
  const auto i = static_cast<std::size_t>(index_);
  index_ += 8;
  std::uint64_t v = 0;
  for (int b = 7; b >= 0; --b) v = (v << 8) | bytes_[i + static_cast<std::size_t>(b)];
  return v;
}

std::int64_t PdbByteReader::long_value() { return static_cast<std::int64_t>(unsigned_long()); }

std::int32_t PdbByteReader::var_sized_int(int bits) {
  if (bits == 16) return short_value();
  if (bits == 32) return int_value();
  throw PdbError("Bad int size");
}

std::int64_t PdbByteReader::var_sized_uint(int bits) {
  if (bits == 8) return unsigned_byte();
  if (bits == 16) return unsigned_short();
  if (bits == 32) return unsigned_int();
  throw PdbError("Bad int size");
}

std::int64_t PdbByteReader::var_sized_offset(int bits) {
  if (bits == 16) return unsigned_short();
  if (bits == 32) return unsigned_int();
  throw PdbError("Bad offset size");
}

std::int32_t PdbByteReader::var_sized_count(int bits) {
  if (bits == 16) return unsigned_short();
  if (bits == 32) return int_value();
  throw PdbError("Bad count size");
}

std::vector<std::uint8_t> PdbByteReader::bytes(int count) {
  check(count);
  std::vector<std::uint8_t> out(bytes_.begin() + index_, bytes_.begin() + index_ + count);
  index_ += count;
  return out;
}

std::vector<std::uint8_t> PdbByteReader::bytes_remaining() {
  std::vector<std::uint8_t> out(bytes_.begin() + index_, bytes_.end());
  index_ = limit();
  return out;
}

std::vector<std::uint8_t> PdbByteReader::short_length_prefixed_bytes() {
  check(2);
  return bytes(unsigned_short());
}

PdbByteReader::Guid PdbByteReader::guid() {
  check(16);
  Guid g;
  g.data1 = unsigned_int();
  g.data2 = unsigned_short();
  g.data3 = unsigned_short();
  const std::vector<std::uint8_t> rest = bytes(8);
  std::copy(rest.begin(), rest.end(), g.data4);
  return g;
}

std::string PdbByteReader::Guid::str() const {
  char buf[48];
  std::snprintf(buf, sizeof buf, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", data1, data2, data3, data4[0], data4[1], data4[2], data4[3], data4[4],
                data4[5], data4[6], data4[7]);
  return buf;
}

int PdbByteReader::null_terminator(int width) const {
  // findNullTerminatorIndex: `width` zero bytes in a row, wherever they fall.
  int count = 0;
  for (int i = index_; i < limit();) {
    if (bytes_[static_cast<std::size_t>(i++)] == 0) {
      if (++count == width) return i - width;
    } else {
      count = 0;
    }
  }
  return limit();
}

namespace {

/// new String(bytes, offset, count, charset)'s bounds check (JDK 21's Preconditions): a string
/// read from past the end, where the last one ended at it, has a count of -1.
void check_string_bounds(int offset, int count, int length) {
  if (offset < 0 || count < 0 || offset > length - count) {
    throw PdbRuntimeError("StringIndexOutOfBoundsException", "Range [" + std::to_string(offset) + ", " + std::to_string(offset) + " + " + std::to_string(count) +
                                                                 ") out of bounds for length " + std::to_string(length));
  }
}

}  // namespace

std::string PdbByteReader::null_terminated_string() {
  const int start = index_;
  const int end = null_terminator(1);
  index_ = end + 1;
  if (end == start) return {};
  check_string_bounds(start, end - start, limit());
  return program::java_string(std::span(bytes_.data() + start, static_cast<std::size_t>(end - start)), "UTF-8").value_or(std::string());
}

std::string PdbByteReader::null_terminated_wide_string() {
  const int start = index_;
  const int end = null_terminator(2);
  index_ = end + 2;
  if (end == start) return {};
  check_string_bounds(start, end - start, limit());
  return program::java_string(std::span(bytes_.data() + start, static_cast<std::size_t>(end - start)), "UTF-16LE").value_or(std::string());
}

std::string PdbByteReader::byte_length_prefixed_string() {
  const int length = unsigned_byte();
  if (length == 0) return {};
  const int start = index_;
  index_ += length;
  if (start + length > limit()) throw PdbError("Error parsing String: java.lang.StringIndexOutOfBoundsException");
  return program::java_string(std::span(bytes_.data() + start, static_cast<std::size_t>(length)), "UTF-8").value_or(std::string());
}

int PdbByteReader::align4() {
  const int excess = (index_ - align_marker_) & 0x3;
  const int pad = excess == 0 ? 0 : 4 - excess;
  index_ += pad;
  return pad;
}

int PdbByteReader::skip_padding() {
  const int start = index_;
  while (index_ < limit() && (bytes_[static_cast<std::size_t>(index_)] & 0xf0) == 0xf0) ++index_;
  return index_ - start;
}

void PdbByteReader::skip(int count) { index_ = count > limit() - index_ ? limit() : index_ + count; }

// --- MSF --------------------------------------------------------------------------------------------

std::unique_ptr<Msf> Msf::parse(ByteProvider provider) {
  auto msf = std::unique_ptr<Msf>(new Msf());
  msf->provider_ = std::move(provider);
  const auto starts = [&](std::string_view id) {
    // detected: readBytes of the identification's length, an IOException short of it.
    if (msf->provider_.length() < id.size()) throw IoError("Unable to read past EOF");
    return std::memcmp(msf->provider_.bytes().data(), id.data(), id.size()) == 0;
  };
  int size_offset = 0;
  if (starts(kMsf200)) {
    msf->version_ = 200;
    size_offset = static_cast<int>(kMsf200.size()) + 2;
  } else if (starts(kMsf700)) {
    msf->version_ = 700;
    size_offset = static_cast<int>(kMsf700.size()) + 3;
  } else {
    throw PdbError("MSF format not detected");
  }
  // deserialize: the header page, read at the starting page size.
  std::vector<std::uint8_t> page(static_cast<std::size_t>(msf->page_size_));
  msf->read_pages(0, 0, msf->page_size_, page.data());
  PdbByteReader r(std::move(page));
  r.set_index(size_offset);
  msf->page_size_ = r.int_value();
  const std::int32_t fpm_page = msf->version_ == 200 ? r.short_value() : r.int_value();
  msf->num_pages_ = msf->version_ == 200 ? r.short_value() : r.int_value();
  msf->configure();
  // The directory stream: its length, then its pages (Msf700: by way of the pages that list them).
  MsfStream directory;
  directory.length = r.int_value();
  (void)r.int_value();  // the map table's address
  if (msf->version_ == 200) {
    msf->page_numbers(r, directory);
  } else {
    MsfStream list;
    list.length = msf->ceil_pages(directory.length) * 4;
    msf->page_numbers(r, list);
    PdbByteReader pages(msf->read(list, 0, list.length));
    msf->page_numbers(pages, directory);
  }
  // The free page map, read only for what reading it can throw.
  if (msf->version_ == 200) {
    const std::int32_t size = (msf->page_size_ == 0x400 ? 8 : msf->page_size_ == 0x800 ? 4 : 1) * msf->page_size_;
    std::vector<std::uint8_t> fpm(static_cast<std::size_t>(size));
    msf->read_pages(fpm_page, 0, size, fpm.data());
  } else {
    std::int64_t count = (static_cast<std::int64_t>(msf->num_pages_) + (std::int64_t{1} << (msf->log2_page_size_ + 3)) - 1) >> (msf->log2_page_size_ + 3);
    std::int32_t next = fpm_page;
    std::vector<std::uint8_t> fpm(static_cast<std::size_t>(msf->page_size_));
    while (count-- > 0) {
      msf->read_pages(next, 0, msf->page_size_, fpm.data());
      next += msf->page_size_;  // MsfFreePageMap700 moves on by a page's size, as Java does
    }
  }
  // MsfStreamTable.deserialize.
  PdbByteReader table(msf->read(directory, 0, directory.length));
  const std::int32_t count = table.int_value();
  const std::int32_t max = msf->version_ == 200 ? 0x1000 : 0x10000;
  if (count >= max) {
    char buf[96];
    std::snprintf(buf, sizeof buf, "Maximum number of MsfStream exceeded (0X%X >= 0X%X)", count, max);
    throw PdbError(buf);
  }
  for (std::int32_t i = 0; i < count; ++i) {
    MsfStream s;
    s.length = table.int_value();
    if (msf->version_ == 200) (void)table.int_value();
    msf->streams_.emplace_back(std::move(s));
  }
  for (auto& s : msf->streams_) msf->page_numbers(table, *s);
  if (msf->streams_.empty()) {
    msf->streams_.emplace_back(std::move(directory));
  } else {
    msf->streams_.front() = std::move(directory);
  }
  return msf;
}

void Msf::configure() {
  // configureParameters.
  const std::int32_t s = page_size_;
  if (version_ == 200 && (s == 0x400 || s == 0x800 || s == 0x1000)) {
    log2_page_size_ = s == 0x400 ? 10 : s == 0x800 ? 11 : 12;
    return;
  }
  if (version_ == 700 && (s == 0x200 || s == 0x400 || s == 0x800 || s == 0x1000 || s == 0x2000)) {
    log2_page_size_ = s == 0x200 ? 9 : s == 0x400 ? 10 : s == 0x800 ? 11 : s == 0x1000 ? 12 : 13;
    return;
  }
  throw PdbError("Unknown page size: 0X" + hex_upper(static_cast<std::uint32_t>(s)));
}

void Msf::page_numbers(PdbByteReader& r, MsfStream& s) const {
  // deserializePageNumbers: a page number of 0 ends the list.
  const std::int32_t count = ceil_pages(s.length);
  for (std::int32_t i = 0; i < count; ++i) {
    const std::int32_t page = version_ == 200 ? r.unsigned_short() : r.int_value();
    if (page == 0) break;
    s.pages.push_back(page);
  }
}

void Msf::read_pages(std::int32_t page, std::int32_t offset, std::int32_t count, std::uint8_t* out) const {
  // MsfFileReader.read.
  if (count < 1) throw IoError("Must request at least one byte in MSF read");
  if (offset < 0 || offset >= page_size_) throw IoError("Offset must be in range [0, " + std::to_string(page_size_) + ") in for MSF read");
  const std::int64_t at = offset + static_cast<std::int64_t>(page) * page_size_;
  if (((static_cast<std::int64_t>(offset) + count + page_size_ - 1) >> log2_page_size_) > num_pages_) throw IoError("Invalid MSF configuration");
  if (at < 0 || static_cast<std::uint64_t>(at) + static_cast<std::uint64_t>(count) > provider_.length()) throw IoError("Unable to read past EOF");
  std::memcpy(out, provider_.bytes().data() + at, static_cast<std::size_t>(count));
}

const MsfStream* Msf::stream(int number) const {
  if (number < 0 || number >= num_streams() || !streams_[static_cast<std::size_t>(number)]) return nullptr;
  return &*streams_[static_cast<std::size_t>(number)];
}

std::vector<std::uint8_t> Msf::read(const MsfStream& s, std::int32_t offset, std::int32_t count) const {
  if (offset < 0 || offset > s.length) throw IoError("Offset out of range.");
  if (count > s.length - offset) throw IoError("Not enough data left.");
  if (count <= 0) return {};
  std::vector<std::uint8_t> out(static_cast<std::size_t>(count));
  std::int32_t remaining = count, written = 0;
  std::size_t page = static_cast<std::size_t>(offset >> log2_page_size_);
  const std::int32_t within = offset & (page_size_ - 1);
  const auto page_at = [&](std::size_t i) {
    if (i >= s.pages.size()) throw IoError("Index " + std::to_string(i) + " out of bounds for length " + std::to_string(s.pages.size()));
    return s.pages[i];
  };
  if (within != 0) {
    const std::int32_t first = std::min(page_size_ - within, remaining);
    read_pages(page_at(page), within, first, out.data());
    remaining -= first;
    written += first;
    ++page;
  }
  while (remaining > 0) {
    // Pages that follow on in the file are read together.
    const std::int32_t first_page = page_at(page);
    std::int32_t last = first_page, run = 0;
    do {
      ++page;
      // Java's int wraps; a page number at INT32_MAX isn't followed by one (pdb_fuzz).
      last = static_cast<std::int32_t>(static_cast<std::uint32_t>(last) + 1U);
      const std::int32_t n = std::min(page_size_, remaining);
      run += n;
      remaining -= n;
    } while (remaining > 0 && page_at(page) == last);
    read_pages(first_page, 0, run, out.data() + written);
    written += run;
  }
  return out;
}

std::vector<std::uint8_t> Msf::read_all(int number) const {
  const MsfStream* s = stream(number);
  if (s == nullptr || s->length <= 0) return {};
  return read(*s, 0, s->length);
}

}  // namespace geryon::formats::pdb
