#include "geryon/base/hash.hh"

#include <openssl/evp.h>

#include <exception>

namespace geryon {

struct Sha256::State {
  EVP_MD_CTX* ctx = nullptr;
  ~State() { EVP_MD_CTX_free(ctx); }
};

Sha256::Sha256() : state_(std::make_unique<State>()) {
  state_->ctx = EVP_MD_CTX_new();
  // Only allocation can fail here; there is nothing sensible to continue with.
  if (state_->ctx == nullptr || EVP_DigestInit_ex(state_->ctx, EVP_sha256(), nullptr) != 1) std::terminate();
}

Sha256::~Sha256() = default;

void Sha256::update(std::span<const std::byte> data) {
  if (!data.empty()) EVP_DigestUpdate(state_->ctx, data.data(), data.size());
}

std::array<std::uint8_t, 32> Sha256::finish() {
  std::array<std::uint8_t, 32> digest{};
  unsigned int n = 0;
  EVP_DigestFinal_ex(state_->ctx, digest.data(), &n);
  return digest;
}

std::string to_hex(std::span<const std::byte> data) {
  constexpr char digits[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (std::byte b : data) {
    const auto v = static_cast<std::uint8_t>(b);
    out.push_back(digits[v >> 4]);
    out.push_back(digits[v & 0xf]);
  }
  return out;
}

std::string md5_hex(std::span<const std::byte> data) {
  std::array<std::uint8_t, 16> digest{};
  unsigned int n = 0;
  if (EVP_Digest(data.data(), data.size(), digest.data(), &n, EVP_md5(), nullptr) != 1) std::terminate();
  return to_hex(std::as_bytes(std::span(digest)));
}

std::string sha256_hex(std::span<const std::byte> data) {
  Sha256 h;
  h.update(data);
  const auto d = h.finish();
  return to_hex(std::as_bytes(std::span(d)));
}

}  // namespace geryon
