// FNV1a64MessageDigest, FidHashQuadImpl, X86InstructionSkipper and MessageDigestFidHasher.hash's
// arithmetic (Ghidra's FunctionID and Generic modules).

#include <algorithm>
#include <array>
#include <cstdio>

#include "geryon/formats/fid/fid.hh"

namespace geryon::formats::fid {

namespace {

constexpr std::size_t kBufferSize = 110000;  // MessageDigestFidHasher.BUFFER_SIZE

// The hashes' constants, as Java's ints.
constexpr std::uint32_t kOperandSalt = 7777;
constexpr std::uint32_t kScalarPlaceholder = 0xfeeddead;
constexpr std::uint32_t kScalarMix = 1234567, kScalarMultiplier = 67999;
constexpr std::uint32_t kRegisterMix = 7654321, kRegisterMultiplier = 98777;

// X86InstructionSkipper.PATTERNS. Changing them means rebuilding every x86 database.
constexpr std::array<std::array<std::uint8_t, 10>, 17> kX86Patterns{{
    {1, 0x90},
    {2, 0x8b, 0xc0},
    {2, 0x8b, 0xc9},
    {2, 0x8b, 0xd2},
    {2, 0x8b, 0xdb},
    {2, 0x8b, 0xe4},
    {2, 0x8b, 0xed},
    {2, 0x8b, 0xf6},
    {2, 0x8b, 0xff},
    {2, 0x66, 0x90},
    {3, 0x0f, 0x1f, 0x00},
    {4, 0x0f, 0x1f, 0x40, 0x00},
    {5, 0x0f, 0x1f, 0x44, 0x00, 0x00},
    {6, 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00},
    {7, 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00},
    {8, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00},
    {9, 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00},
}};

}  // namespace

void Fnv1a64::update_int(std::int32_t v) {
  const auto u = static_cast<std::uint32_t>(v);
  update(static_cast<std::uint8_t>(u >> 24));
  update(static_cast<std::uint8_t>(u >> 16));
  update(static_cast<std::uint8_t>(u >> 8));
  update(static_cast<std::uint8_t>(u));
}

std::int64_t Fnv1a64::digest_long() {
  const auto out = static_cast<std::int64_t>(value_);
  reset();
  return out;
}

std::string HashQuad::str() const {
  // " FH: <hex> (<size>) +<additional> XH: <hex>", Long.toHexString's unsigned hex.
  char text[96];
  std::snprintf(text, sizeof text, " FH: %llx (%d) +%d XH: %llx", static_cast<unsigned long long>(full_hash), code_unit_size,
                specific_hash_additional_size, static_cast<unsigned long long>(specific_hash));
  return text;
}

bool x86_should_skip(std::span<const std::uint8_t> buffer, int size) {
  for (const auto& pattern : kX86Patterns) {
    if (pattern[0] != size) continue;
    if (static_cast<std::size_t>(size) > buffer.size()) continue;
    if (std::equal(pattern.begin() + 1, pattern.begin() + 1 + size, buffer.begin())) return true;
  }
  return false;
}

std::optional<std::pair<int, int>> relocation_range(const std::vector<std::uint8_t>& mask, int length) {
  // hasRelocation: minAddress moves past each leading zero byte, maxAddress back from the code
  // unit's end past each trailing one.
  int first = 0;
  for (const std::uint8_t b : mask) {
    if (b != 0) break;
    ++first;
  }
  int last = length - 1;
  for (auto it = mask.rbegin(); it != mask.rend(); ++it) {
    if (*it != 0) break;
    --last;
  }
  if (first > last) return std::nullopt;
  return std::pair{first, last};
}

Hasher::Hasher(bool x86, int short_code_unit_limit) : x86_(x86), limit_(short_code_unit_limit), buffer_(kBufferSize, 0) {}

void Hasher::reset() {
  full_.reset();
  specific_.reset();
  specific_count_ = 0;
  call_count_ = 0;
  index_ = -1;
  stopped_ = false;
}

bool Hasher::add(const CodeUnit& unit) {
  if (stopped_) return false;
  ++index_;
  if (index_ >= 32767 - 1) {  // Short.MAX_VALUE - 1
    stopped_ = true;
    return false;
  }
  const int fetch = std::clamp(unit.length, 0, static_cast<int>(kBufferSize));
  const int read = static_cast<int>(std::min<std::size_t>(unit.bytes.size(), static_cast<std::size_t>(fetch)));
  std::copy_n(unit.bytes.begin(), read, buffer_.begin());
  // A skipper looks at as much as was asked for: past what was read is what the buffer held.
  if (x86_ && x86_should_skip(std::span(buffer_).first(static_cast<std::size_t>(fetch)), fetch)) {
    --index_;  // not counted in the score
    return true;
  }
  if (unit.call) ++call_count_;
  // The specific hash takes the operands' scalars, the full hash only that one was there.
  for (std::size_t ii = 0; ii < unit.operands.size(); ++ii) {
    const Operand& op = unit.operands[ii];
    if (op.mask == nullptr) continue;
    // Java's int arithmetic, wrapping.
    std::uint32_t specific = static_cast<std::uint32_t>(ii + 1) * kOperandSalt;
    std::uint32_t full = specific;
    for (const OpObject& object : op.objects) {
      switch (object.kind) {
        case OpObject::Kind::Scalar: {
          std::int64_t val = object.value;
          if (op.relocated) {
            val = static_cast<std::int32_t>(kScalarPlaceholder);  // part of an address
          } else if (op.scalar_type) {
            if (op.address_type) {
              val = static_cast<std::int32_t>(kScalarPlaceholder);
            } else {
              ++specific_count_;
            }
          } else if (val >= 256 || val <= -256) {  // only a small part of an operand counts
            val = static_cast<std::int32_t>(kScalarPlaceholder);
          } else {
            ++specific_count_;
          }
          specific += (static_cast<std::uint32_t>(val) + kScalarMix) * kScalarMultiplier;
          full += kScalarPlaceholder;
          break;
        }
        case OpObject::Kind::Register: {
          const std::uint32_t val = (static_cast<std::uint32_t>(object.value) + kRegisterMix) * kRegisterMultiplier;
          full += val;
          specific += val;
          break;
        }
        case OpObject::Kind::Address:
          specific += (kScalarPlaceholder + kScalarMix) * kScalarMultiplier;
          full += kScalarPlaceholder;
          break;
        case OpObject::Kind::Other:
          break;
      }
    }
    full_.update_int(static_cast<std::int32_t>(full));
    specific_.update_int(static_cast<std::int32_t>(specific));
  }
  if (unit.instruction_mask != nullptr) {
    const std::vector<std::uint8_t>& mask = *unit.instruction_mask;
    for (std::size_t i = 0; i < mask.size() && i < buffer_.size(); ++i) buffer_[i] &= mask[i];
  } else {
    // A prototype without masks (a NullPointerException): the code unit counts as constant.
    std::fill_n(buffer_.begin(), read, std::uint8_t{0xa5});
  }
  full_.update(std::span(buffer_).first(static_cast<std::size_t>(read)));
  specific_.update(std::span(buffer_).first(static_cast<std::size_t>(read)));
  return true;
}

std::optional<HashQuad> Hasher::finish() {
  ++index_;  // now a count
  if (index_ < limit_) return std::nullopt;
  HashQuad quad;
  quad.code_unit_size = static_cast<std::int16_t>(index_ - call_count_);
  quad.full_hash = full_.digest_long();
  quad.specific_hash_additional_size = static_cast<std::int8_t>(std::min(specific_count_, 127));
  quad.specific_hash = specific_.digest_long();
  return quad;
}

}  // namespace geryon::formats::fid
