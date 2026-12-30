#include "hex_records.hh"

#include <cstdio>

namespace geryon::exporting::detail {

namespace {

void hex2(std::string& out, std::uint8_t b) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  out += kHex[b >> 4];
  out += kHex[b & 15];
}

}  // namespace

std::string IntelHex::record(int type, std::uint16_t offset, const std::vector<std::uint8_t>& data) {
  // IntelHexRecord.format: ":LLAAAATT" the data and the checksum, upper case.
  std::string out = ":";
  unsigned sum = static_cast<unsigned>(data.size()) + (offset >> 8) + (offset & 0xff) + static_cast<unsigned>(type);
  hex2(out, static_cast<std::uint8_t>(data.size()));
  hex2(out, static_cast<std::uint8_t>(offset >> 8));
  hex2(out, static_cast<std::uint8_t>(offset & 0xff));
  hex2(out, static_cast<std::uint8_t>(type));
  for (const std::uint8_t b : data) {
    hex2(out, b);
    sum += b;
  }
  hex2(out, static_cast<std::uint8_t>((0x100 - (sum & 0xff)) & 0xff));
  return out;
}

void IntelHex::emit(bool partial) {
  if (bytes_.empty() || !start_) return;
  if (!partial || !align_) line_(record(0, static_cast<std::uint16_t>(*start_ & 0xffff), bytes_));
  bytes_.clear();
  start_.reset();
}

void IntelHex::add(std::uint64_t address, std::uint8_t byte) {
  const std::uint64_t segment = address & 0xffff0000;
  if (!segment_ || *segment_ != segment) {
    emit(true);
    line_(record(4, 0, {static_cast<std::uint8_t>(address >> 24), static_cast<std::uint8_t>(address >> 16)}));
    segment_ = segment;
  }
  // A gap: what's gathered goes before it (Ghidra's would carry it on to the wrong addresses).
  if (start_ && address != next_) emit(true);
  if (!start_) start_ = address;
  bytes_.push_back(byte);
  next_ = address + 1;
  if (static_cast<int>(bytes_.size()) >= size_) emit(false);
}

void IntelHex::finish(std::optional<std::uint64_t> entry) {
  emit(true);
  if (entry) {
    const std::uint64_t e = *entry;
    line_(record(5, 0, {static_cast<std::uint8_t>(e >> 24), static_cast<std::uint8_t>(e >> 16), static_cast<std::uint8_t>(e >> 8), static_cast<std::uint8_t>(e)}));
  }
  line_(record(1, 0, {}));
}

std::string SRecords::record(char type, std::uint64_t address, int address_bytes, const std::vector<std::uint8_t>& data) {
  std::string out = "S";
  out += type;
  const auto count = static_cast<unsigned>(address_bytes + static_cast<int>(data.size()) + 1);
  unsigned sum = count;
  hex2(out, static_cast<std::uint8_t>(count));
  for (int i = address_bytes - 1; i >= 0; --i) {
    const auto b = static_cast<std::uint8_t>(address >> (8 * i));
    hex2(out, b);
    sum += b;
  }
  for (const std::uint8_t b : data) {
    hex2(out, b);
    sum += b;
  }
  hex2(out, static_cast<std::uint8_t>(~sum & 0xff));
  return out;
}

void SRecords::header(const std::string& name) {
  std::vector<std::uint8_t> data(name.begin(), name.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(name.size(), 64)));
  line_(record('0', 0, 2, data));
}

void SRecords::emit() {
  if (bytes_.empty() || !start_) return;
  line_(record(width_ == 2 ? '1' : width_ == 3 ? '2' : '3', *start_, width_, bytes_));
  ++count_;
  bytes_.clear();
  start_.reset();
}

void SRecords::add(std::uint64_t address, std::uint8_t byte) {
  if (start_ && address != next_) emit();
  if (!start_) start_ = address;
  bytes_.push_back(byte);
  next_ = address + 1;
  if (static_cast<int>(bytes_.size()) >= size_) emit();
}

void SRecords::finish(std::optional<std::uint64_t> entry) {
  emit();
  if (count_ <= 0xffff) {
    line_(record('5', count_, 2, {}));
  } else if (count_ <= 0xffffff) {
    line_(record('6', count_, 3, {}));
  }
  line_(record(width_ == 2 ? '9' : width_ == 3 ? '8' : '7', entry.value_or(0), width_, {}));
}

}  // namespace geryon::exporting::detail
