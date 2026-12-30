#pragma once

// Intel HEX (IntelHexRecordWriter) and Motorola S-record lines, a record at a time.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace geryon::exporting::detail {

/// IntelHexRecordWriter for linear address spaces: data records of up to `size` bytes, an
/// extended linear address record (type 04) whenever the upper 16 bits change, a start linear
/// address record (05) for the entry point, and the end of file. Unlike Ghidra's, a record ends at
/// every gap between addresses, so no byte lands at the wrong address. With `align`, a record
/// shorter than `size` isn't written (Align To Record Size).
class IntelHex {
 public:
  IntelHex(int size, bool align, std::function<void(const std::string&)> line) : size_(size), align_(align), line_(std::move(line)) {}
  void add(std::uint64_t address, std::uint8_t byte);
  void finish(std::optional<std::uint64_t> entry);
  [[nodiscard]] static std::string record(int type, std::uint16_t offset, const std::vector<std::uint8_t>& data);

 private:
  void emit(bool partial);
  int size_;
  bool align_;
  std::function<void(const std::string&)> line_;
  std::optional<std::uint64_t> segment_;
  std::optional<std::uint64_t> start_;
  std::uint64_t next_ = 0;
  std::vector<std::uint8_t> bytes_;
};

/// Motorola S-records: an S0 header, S1, S2 or S3 data records by the widest address, an S5 (or
/// S6) count, and an S9, S8 or S7 end with the entry point.
class SRecords {
 public:
  SRecords(int size, int address_bytes, std::function<void(const std::string&)> line) : size_(size), width_(address_bytes), line_(std::move(line)) {}
  void header(const std::string& name);
  void add(std::uint64_t address, std::uint8_t byte);
  void finish(std::optional<std::uint64_t> entry);
  [[nodiscard]] static std::string record(char type, std::uint64_t address, int address_bytes, const std::vector<std::uint8_t>& data);

 private:
  void emit();
  int size_, width_;
  std::function<void(const std::string&)> line_;
  std::optional<std::uint64_t> start_;
  std::uint64_t next_ = 0;
  std::vector<std::uint8_t> bytes_;
  std::uint64_t count_ = 0;
};

}  // namespace geryon::exporting::detail
