#pragma once

#include <map>
#include <memory>
#include <string>
#include <string_view>

#include "geryon/base/error.hh"

namespace geryon::ai {

/// Where API keys are kept by name: the Secret Service, or a stand-in.
class KeyStore {
 public:
  virtual ~KeyStore() = default;
  /// Whether it can keep keys now: why not, if not (no Secret Service running).
  [[nodiscard]] virtual Result<void> available() = 0;
  [[nodiscard]] virtual Result<std::string> lookup(std::string_view name) = 0;
  [[nodiscard]] virtual Result<void> store(std::string_view name, std::string_view key) = 0;
  [[nodiscard]] virtual Result<void> forget(std::string_view name) = 0;
};

/// The desktop's Secret Service (GNOME Keyring, KWallet …) through libsecret, under the schema
/// "org.geryon.ApiKey" by the attribute "name".
[[nodiscard]] std::unique_ptr<KeyStore> secret_service();
/// Keys kept in memory alone: for tests, which never touch the user's keyring.
[[nodiscard]] std::unique_ptr<KeyStore> memory_store();

/// The key a profile's reference names: "secret:<name>" from the store, "env:<NAME>" from the
/// environment, none for an empty reference. NotFound says which is missing.
[[nodiscard]] Result<std::string> resolve_key(std::string_view reference, KeyStore& store);

}  // namespace geryon::ai
