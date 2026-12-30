#include "geryon/copy/checksums.hh"

#include <algorithm>
#include <array>

#include <openssl/evp.h>

#include "geryon/program/program.hh"

namespace geryon::copy {

namespace {

std::vector<std::uint8_t> big_endian(std::uint64_t v, int bytes) {
  std::vector<std::uint8_t> out(static_cast<std::size_t>(bytes));
  for (int i = bytes - 1; i >= 0; --i) {
    out[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(v & 0xff);
    v >>= 8;
  }
  return out;
}

std::uint64_t complemented(std::uint64_t v, const ChecksumOptions& o) {
  if (o.ones_complement) return ~v;
  if (o.twos_complement) return ~v + 1;
  return v;
}

/// BasicChecksumAlgorithm: bytes summed (or XORed) as words of `size` bytes.
class Sum final : public Checksum {
 public:
  Sum(int size, const ChecksumOptions& o, bool little) : size_(size), options_(o), little_(little) {}
  void update(std::span<const std::byte> bytes) override {
    for (const std::byte b : bytes) {
      const auto v = static_cast<std::uint64_t>(b);
      const int place = size_ == 1 ? 0 : little_ ? static_cast<int>(i_ % static_cast<std::uint64_t>(size_)) : (size_ - 1) - static_cast<int>(i_ % static_cast<std::uint64_t>(size_));
      const std::uint64_t next = v << (place * 8);
      sum_ = options_.xor_words ? sum_ ^ next : sum_ + next;
      ++i_;
    }
  }
  std::vector<std::uint8_t> finish() override {
    std::uint64_t sum = sum_;
    if (options_.carry) {
      const std::uint64_t max = std::uint64_t{1} << (size_ * 8);
      while (sum >= max) sum = (sum & (max - 1)) + (sum >> (size_ * 8));
    }
    return big_endian(complemented(sum, options_), size_);
  }

 private:
  int size_;
  ChecksumOptions options_;
  bool little_;
  std::uint64_t sum_ = 0, i_ = 0;
};

class Adler32 final : public Checksum {
 public:
  explicit Adler32(const ChecksumOptions& o) : options_(o) {}
  void update(std::span<const std::byte> bytes) override {
    for (const std::byte b : bytes) {
      a_ = (a_ + static_cast<std::uint32_t>(b)) % 65521;
      b_ = (b_ + a_) % 65521;
    }
  }
  std::vector<std::uint8_t> finish() override { return big_endian(complemented((std::uint64_t{b_} << 16) | a_, options_), 4); }

 private:
  ChecksumOptions options_;
  std::uint32_t a_ = 1, b_ = 0;
};

/// A reflected CRC (CRC-16/ARC, CRC-32, CRC-32C, CRC-64/XZ): its polynomial, start and final XOR.
class ReflectedCrc final : public Checksum {
 public:
  ReflectedCrc(int bytes, std::uint64_t poly, std::uint64_t init, std::uint64_t xorout, const ChecksumOptions& o)
      : bytes_(bytes), crc_(init), xorout_(xorout), options_(o) {
    for (std::uint64_t i = 0; i < 256; ++i) {
      std::uint64_t c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1) != 0 ? (c >> 1) ^ poly : c >> 1;
      table_[i] = c;
    }
  }
  void update(std::span<const std::byte> bytes) override {
    for (const std::byte b : bytes) crc_ = table_[(crc_ ^ static_cast<std::uint64_t>(b)) & 0xff] ^ (crc_ >> 8);
  }
  std::vector<std::uint8_t> finish() override {
    const std::uint64_t mask = bytes_ == 8 ? ~std::uint64_t{0} : (std::uint64_t{1} << (bytes_ * 8)) - 1;
    return big_endian(complemented((crc_ ^ xorout_) & mask, options_), bytes_);
  }

 private:
  int bytes_;
  std::uint64_t crc_, xorout_;
  ChecksumOptions options_;
  std::array<std::uint64_t, 256> table_{};
};

/// CRC16CCITTChecksumAlgorithm: 0x1021, not reflected, from 0xFFFF.
class Ccitt final : public Checksum {
 public:
  explicit Ccitt(const ChecksumOptions& o) : options_(o) {
    for (std::uint32_t i = 0; i < 256; ++i) {
      std::uint32_t e = i << 8;
      for (int j = 0; j < 8; ++j) e = (e & 0x8000) != 0 ? (e << 1) ^ 0x1021 : e << 1;
      table_[i] = e & 0xffff;
    }
  }
  void update(std::span<const std::byte> bytes) override {
    for (const std::byte b : bytes) sum_ = table_[((sum_ >> 8) & 0xff) ^ static_cast<std::uint32_t>(b)] ^ ((sum_ & 0xff) << 8);
  }
  std::vector<std::uint8_t> finish() override { return big_endian(complemented(sum_, options_), 2); }

 private:
  ChecksumOptions options_;
  std::array<std::uint32_t, 256> table_{};
  std::uint64_t sum_ = 0xffff;
};

/// RFC 1319's MD2, which OpenSSL leaves out.
class Md2 final : public Checksum {
 public:
  void update(std::span<const std::byte> bytes) override {
    for (const std::byte b : bytes) {
      buffer_[used_++] = static_cast<std::uint8_t>(b);
      if (used_ == 16) {
        block(buffer_);
        used_ = 0;
      }
    }
  }
  std::vector<std::uint8_t> finish() override {
    const auto pad = static_cast<std::uint8_t>(16 - used_);
    while (used_ < 16) buffer_[used_++] = pad;
    block(buffer_);
    const std::array<std::uint8_t, 16> check = checksum_;
    block(check, false);
    return {state_.begin(), state_.begin() + 16};
  }

 private:
  static constexpr std::array<std::uint8_t, 256> kS = {
      41,  46,  67,  201, 162, 216, 124, 1,   61,  54,  84,  161, 236, 240, 6,   19,  98,  167, 5,   243, 192, 199, 115, 140, 152, 147, 43,  217, 188, 76,  130, 202,
      30,  155, 87,  60,  253, 212, 224, 22,  103, 66,  111, 24,  138, 23,  229, 18,  190, 78,  196, 214, 218, 158, 222, 73,  160, 251, 245, 142, 187, 47,  238, 122,
      169, 104, 121, 145, 21,  178, 7,   63,  148, 194, 16,  137, 11,  34,  95,  33,  128, 127, 93,  154, 90,  144, 50,  39,  53,  62,  204, 231, 191, 247, 151, 3,
      255, 25,  48,  179, 72,  165, 181, 209, 215, 94,  146, 42,  172, 86,  170, 198, 79,  184, 56,  210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4,   241,
      69,  157, 112, 89,  100, 113, 135, 32,  134, 91,  207, 101, 230, 45,  168, 2,   27,  96,  37,  173, 174, 176, 185, 246, 28,  70,  97,  105, 52,  64,  126, 15,
      85,  71,  163, 35,  221, 81,  175, 58,  195, 92,  249, 206, 186, 197, 234, 38,  44,  83,  13,  110, 133, 40,  132, 9,   211, 223, 205, 244, 65,  129, 77,  82,
      106, 220, 55,  200, 108, 193, 171, 250, 36,  225, 123, 8,   12,  189, 177, 74,  120, 136, 149, 139, 227, 99,  232, 109, 233, 203, 213, 254, 59,  0,   29,  57,
      242, 239, 183, 14,  102, 88,  208, 228, 166, 119, 114, 248, 235, 117, 75,  10,  49,  68,  80,  180, 143, 237, 31,  26,  219, 153, 141, 51,  159, 17,  131, 20};
  void block(const std::array<std::uint8_t, 16>& in, bool checksum = true) {
    for (int j = 0; j < 16; ++j) {
      state_[16 + j] = in[j];
      state_[32 + j] = static_cast<std::uint8_t>(state_[16 + j] ^ state_[j]);
    }
    unsigned t = 0;
    for (int j = 0; j < 18; ++j) {
      for (int k = 0; k < 48; ++k) t = state_[k] ^= kS[t];
      t = (t + static_cast<unsigned>(j)) & 0xff;
    }
    if (!checksum) return;
    std::uint8_t l = checksum_[15];
    for (int j = 0; j < 16; ++j) l = checksum_[j] ^= kS[in[j] ^ l];
  }
  std::array<std::uint8_t, 48> state_{};
  std::array<std::uint8_t, 16> checksum_{}, buffer_{};
  int used_ = 0;
};

class Digest final : public Checksum {
 public:
  explicit Digest(const EVP_MD* md) : ctx_(EVP_MD_CTX_new()) { EVP_DigestInit_ex(ctx_, md, nullptr); }
  ~Digest() override { EVP_MD_CTX_free(ctx_); }
  Digest(const Digest&) = delete;
  Digest& operator=(const Digest&) = delete;
  void update(std::span<const std::byte> bytes) override { EVP_DigestUpdate(ctx_, bytes.data(), bytes.size()); }
  std::vector<std::uint8_t> finish() override {
    std::array<unsigned char, EVP_MAX_MD_SIZE> out{};
    unsigned n = 0;
    EVP_DigestFinal_ex(ctx_, out.data(), &n);
    return {out.begin(), out.begin() + n};
  }

 private:
  EVP_MD_CTX* ctx_;
};

}  // namespace

std::vector<std::pair<std::uint64_t, std::vector<std::byte>>> relocation_bytes(const program::Program& p, const program::FileBytes& fb) {
  std::vector<std::pair<std::uint64_t, std::vector<std::byte>>> out;
  auto relocations = p.relocations();
  if (!relocations) return out;
  for (const program::Relocation& r : *relocations) {
    if ((r.status != 5 && r.status != 6) || !r.bytes) continue;  // APPLIED, APPLIED_OTHER
    const program::MemoryBlock* block = p.block_at(r.address);
    if (block == nullptr) continue;
    const std::uint64_t in_block = r.address.offset - block->start.offset;
    for (const program::SubBlock& sub : block->subs) {
      if (sub.type != program::SubBlock::FileBytes || sub.int_data != fb.id || in_block < sub.offset || in_block >= sub.offset + sub.length) continue;
      // As many of them as the block holds from there.
      const std::uint64_t room = block->end().offset - r.address.offset + 1;
      std::vector<std::byte> bytes(r.bytes->begin(), r.bytes->begin() + static_cast<std::ptrdiff_t>(std::min<std::uint64_t>(r.bytes->size(), room)));
      out.emplace_back(static_cast<std::uint64_t>(sub.long_data) + (in_block - sub.offset), std::move(bytes));
    }
  }
  return out;
}

const std::vector<ChecksumAlgorithm>& checksum_algorithms() {
  static const std::vector<ChecksumAlgorithm> all = {
      {"checksum8", "Checksum-8", true, true},  {"checksum16", "Checksum-16", true, true}, {"checksum32", "Checksum-32", true, true},
      {"adler32", "Adler-32", true, true},      {"crc16", "CRC-16", true, true},          {"crc16_ccitt", "CRC-16-CCITT", true, true},
      {"crc32", "CRC-32", true, true},          {"crc32c", "CRC-32C", false, true},       {"crc64", "CRC-64", false, true},
      {"md2", "MD2", true, false},              {"md5", "MD5", true, false},              {"sha1", "SHA-1", true, false},
      {"sha256", "SHA-256", true, false},       {"sha384", "SHA-384", true, false},       {"sha512", "SHA-512", true, false},
      {"sha3_256", "SHA3-256", false, false},   {"blake2b", "BLAKE2b-512", false, false},
  };
  return all;
}

Result<std::unique_ptr<Checksum>> Checksum::make(std::string_view id, const ChecksumOptions& o, bool program_big) {
  const bool little = o.word_order == ChecksumOptions::WordOrder::Little || (o.word_order == ChecksumOptions::WordOrder::Program && !program_big);
  if (id == "checksum8") return std::make_unique<Sum>(1, o, little);
  if (id == "checksum16") return std::make_unique<Sum>(2, o, little);
  if (id == "checksum32") return std::make_unique<Sum>(4, o, little);
  if (id == "adler32") return std::make_unique<Adler32>(o);
  if (id == "crc16") return std::make_unique<ReflectedCrc>(2, 0xa001, 0, 0, o);
  if (id == "crc16_ccitt") return std::make_unique<Ccitt>(o);
  if (id == "crc32") return std::make_unique<ReflectedCrc>(4, 0xedb88320, 0xffffffff, 0xffffffff, o);
  if (id == "crc32c") return std::make_unique<ReflectedCrc>(4, 0x82f63b78, 0xffffffff, 0xffffffff, o);
  if (id == "crc64") return std::make_unique<ReflectedCrc>(8, 0xc96c5795d7870f42ULL, ~std::uint64_t{0}, ~std::uint64_t{0}, o);
  if (id == "md2") return std::make_unique<Md2>();
  const EVP_MD* md = id == "md5"       ? EVP_md5()
                     : id == "sha1"    ? EVP_sha1()
                     : id == "sha256"  ? EVP_sha256()
                     : id == "sha384"  ? EVP_sha384()
                     : id == "sha512"  ? EVP_sha512()
                     : id == "sha3_256" ? EVP_sha3_256()
                     : id == "blake2b" ? EVP_blake2b512()
                                       : nullptr;
  if (md == nullptr) return fail(Errc::NotFound, "No checksum " + std::string(id));
  return std::make_unique<Digest>(md);
}

std::string ChecksumResult::hex() const {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  for (const std::uint8_t b : value) {
    out += kHex[b >> 4];
    out += kHex[b & 15];
  }
  return out;
}

std::string ChecksumResult::decimal() const {
  if (value.size() > 8) return hex();
  std::uint64_t v = 0;
  for (const std::uint8_t b : value) v = (v << 8) | b;
  return std::to_string(v);
}

Result<std::vector<ChecksumResult>> checksums(const program::Program& p, const std::vector<std::string>& wanted, const ChecksumOptions& options, ChecksumSource source,
                                             const program::AddressSet* within) {
  std::vector<std::string> ids = wanted;
  if (ids.empty()) {
    for (const ChecksumAlgorithm& a : checksum_algorithms()) ids.emplace_back(a.id);
  }
  std::vector<std::unique_ptr<Checksum>> sums;
  for (const std::string& id : ids) {
    auto made = Checksum::make(id, options, p.big_endian());
    if (!made) return std::unexpected(made.error());
    sums.push_back(std::move(*made));
  }
  std::vector<std::byte> chunk(1 << 16);
  const auto feed = [&](std::span<const std::byte> bytes) {
    for (auto& s : sums) s->update(bytes);
  };
  if (source == ChecksumSource::Memory) {
    // The initialized part of what's asked, in address order (MemoryByteIterator).
    program::AddressSet set = p.loaded_and_initialized();
    if (within != nullptr) set = set.intersection(*within);
    for (const program::AddressSet::Range& r : set.ranges()) {
      for (std::uint64_t at = r.first.offset; at <= r.last.offset;) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), r.last.offset - at + 1));
        if (auto read = p.read(program::Address{r.first.space, at}, std::span(chunk).first(n)); !read) return std::unexpected(read.error());
        feed(std::span(chunk).first(n));
        if (at + n < at) break;
        at += n;
        if (at == 0) break;
      }
    }
  } else {
    if (p.file_bytes().empty()) return fail(Errc::NotFound, "The program keeps no file bytes to sum");
    const program::FileBytes& fb = p.file_bytes().front();
    const auto size = static_cast<std::uint64_t>(fb.size);
    // The file with patches is what the Original File exporter writes: applied relocations' bytes
    // put back (OriginalFileExporter.exportModifiedBytes).
    const std::vector<std::pair<std::uint64_t, std::vector<std::byte>>> relocated =
        source == ChecksumSource::PatchedFile ? relocation_bytes(p, fb) : std::vector<std::pair<std::uint64_t, std::vector<std::byte>>>{};
    for (std::uint64_t at = 0; at < size;) {
      const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), size - at));
      const auto part = std::span(chunk).first(n);
      if (auto read = p.read_file_bytes(fb, at, part, source == ChecksumSource::PatchedFile); !read) return std::unexpected(read.error());
      for (const auto& [offset, bytes] : relocated) {
        for (std::size_t i = 0; i < bytes.size(); ++i) {
          if (offset + i >= at && offset + i < at + n) part[static_cast<std::size_t>(offset + i - at)] = bytes[i];
        }
      }
      feed(part);
      at += n;
    }
  }
  std::vector<ChecksumResult> out;
  for (std::size_t i = 0; i < ids.size(); ++i) out.push_back({ids[i], sums[i]->finish()});
  return out;
}

}  // namespace geryon::copy
