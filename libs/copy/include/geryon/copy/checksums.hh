#pragma once

// Checksums: Ghidra's Generate Checksum algorithms (ComputeChecksumsPlugin) with its
// options, and SHA3-256, BLAKE2b, CRC-32C and CRC-64, over memory or the imported file.

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address_set.hh"

namespace geryon::program {
class Program;
struct FileBytes;
}

namespace geryon::copy {

struct ChecksumAlgorithm {
  std::string_view id;    ///< "crc32", "sha256" …
  std::string_view name;  ///< "CRC-32", as Ghidra names its
  bool ghidra = false;    ///< one of Generate Checksum's
  bool sum = false;       ///< a number (decimal makes sense, the options apply), not a digest
};
[[nodiscard]] const std::vector<ChecksumAlgorithm>& checksum_algorithms();

struct ChecksumOptions {
  /// Checksum-8/16/32: words added (or XORed), the carries folded back in.
  bool xor_words = false, carry = false;
  /// Every sum and CRC: the result's ones' or two's complement.
  bool ones_complement = false, twos_complement = false;
  /// Checksum-16/32's words: big-endian as Ghidra reads them, little, or the program's.
  enum class WordOrder { Big, Little, Program } word_order = WordOrder::Big;
};

/// What's summed: memory (the initialized part of `within`, all loaded initialized memory if
/// none), or the first imported file's bytes as they were or with what's been patched.
enum class ChecksumSource { Memory, OriginalFile, PatchedFile };

struct ChecksumResult {
  std::string id;
  std::vector<std::uint8_t> value;  ///< a sum's most significant byte first; a digest as it is
  [[nodiscard]] std::string hex() const;
  /// A sum as a decimal number; a digest's hex.
  [[nodiscard]] std::string decimal() const;
};

/// One incremental checksum.
class Checksum {
 public:
  virtual ~Checksum() = default;
  virtual void update(std::span<const std::byte> bytes) = 0;
  [[nodiscard]] virtual std::vector<std::uint8_t> finish() = 0;
  [[nodiscard]] static Result<std::unique_ptr<Checksum>> make(std::string_view id, const ChecksumOptions& options, bool program_big_endian = false);
};

/// What OriginalFileExporter puts back over the patched file: each APPLIED or APPLIED_OTHER
/// relocation's stored bytes at its offset in `file`, as many as its block holds.
[[nodiscard]] std::vector<std::pair<std::uint64_t, std::vector<std::byte>>> relocation_bytes(const program::Program& program, const program::FileBytes& file);

/// The checksums `ids` (all of them if none) of what `source` and `within` say, read once.
[[nodiscard]] Result<std::vector<ChecksumResult>> checksums(const program::Program& program, const std::vector<std::string>& ids, const ChecksumOptions& options,
                                                           ChecksumSource source = ChecksumSource::Memory, const program::AddressSet* within = nullptr);

}  // namespace geryon::copy
