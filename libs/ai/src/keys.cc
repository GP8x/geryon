#include "geryon/ai/keys.hh"

#include <libsecret/secret.h>

#include <cstdlib>
#include <mutex>

namespace geryon::ai {

namespace {

const SecretSchema* schema() {
  static const SecretSchema s = {
      "org.geryon.ApiKey", SECRET_SCHEMA_NONE, {{"name", SECRET_SCHEMA_ATTRIBUTE_STRING}, {nullptr, SECRET_SCHEMA_ATTRIBUTE_STRING}}, 0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
  return &s;
}

/// A GError's message, freed.
[[nodiscard]] std::string taken(GError* error) {
  std::string message = error != nullptr && error->message != nullptr ? error->message : "unknown error";
  if (error != nullptr) g_error_free(error);
  return message;
}

class SecretServiceStore final : public KeyStore {
 public:
  Result<void> available() override {
    GError* error = nullptr;
    SecretService* service = secret_service_get_sync(SECRET_SERVICE_NONE, nullptr, &error);
    if (service == nullptr) {
      return fail(Errc::Unsupported, "no Secret Service is running (" + taken(error) + "): give the profile's key as env:<NAME> instead");
    }
    g_object_unref(service);
    return {};
  }
  Result<std::string> lookup(std::string_view name) override {
    const std::string n(name);
    GError* error = nullptr;
    gchar* key = secret_password_lookup_sync(schema(), nullptr, &error, "name", n.c_str(), nullptr);
    if (error != nullptr) return fail(Errc::Io, "the Secret Service couldn't be asked for " + n + ": " + taken(error));
    if (key == nullptr) return fail(Errc::NotFound, "the Secret Service has no key called " + n);
    std::string out(key);
    secret_password_free(key);
    return out;
  }
  Result<void> store(std::string_view name, std::string_view key) override {
    const std::string n(name), k(key), label = "Geryon AI key: " + n;
    GError* error = nullptr;
    if (!secret_password_store_sync(schema(), SECRET_COLLECTION_DEFAULT, label.c_str(), k.c_str(), nullptr, &error, "name", n.c_str(), nullptr)) {
      return fail(Errc::Io, "the Secret Service didn't keep " + n + ": " + taken(error));
    }
    return {};
  }
  Result<void> forget(std::string_view name) override {
    const std::string n(name);
    GError* error = nullptr;
    secret_password_clear_sync(schema(), nullptr, &error, "name", n.c_str(), nullptr);
    if (error != nullptr) return fail(Errc::Io, "the Secret Service didn't forget " + n + ": " + taken(error));
    return {};
  }
};

class MemoryStore final : public KeyStore {
 public:
  Result<void> available() override { return {}; }
  Result<std::string> lookup(std::string_view name) override {
    std::lock_guard lock(mutex_);
    const auto it = keys_.find(std::string(name));
    if (it == keys_.end()) return fail(Errc::NotFound, "no key called " + std::string(name));
    return it->second;
  }
  Result<void> store(std::string_view name, std::string_view key) override {
    std::lock_guard lock(mutex_);
    keys_[std::string(name)] = std::string(key);
    return {};
  }
  Result<void> forget(std::string_view name) override {
    std::lock_guard lock(mutex_);
    keys_.erase(std::string(name));
    return {};
  }

 private:
  std::mutex mutex_;
  std::map<std::string, std::string> keys_;
};

}  // namespace

std::unique_ptr<KeyStore> secret_service() { return std::make_unique<SecretServiceStore>(); }
std::unique_ptr<KeyStore> memory_store() { return std::make_unique<MemoryStore>(); }

Result<std::string> resolve_key(std::string_view reference, KeyStore& store) {
  if (reference.empty()) return std::string();
  if (reference.starts_with("env:")) {
    const std::string name(reference.substr(4));
    const char* value = name.empty() ? nullptr : std::getenv(name.c_str());
    if (value == nullptr || *value == '\0') return fail(Errc::NotFound, "the environment has no " + (name.empty() ? std::string("variable named") : name));
    return std::string(value);
  }
  if (reference.starts_with("secret:")) {
    const std::string_view name = reference.substr(7);
    if (name.empty()) return fail(Errc::InvalidArgument, "secret: names a key in the Secret Service: secret:<name>");
    if (auto ok = store.available(); !ok) return std::unexpected(ok.error());
    return store.lookup(name);
  }
  return fail(Errc::InvalidArgument, "a key is \"secret:<name>\" or \"env:<NAME>\", not the key itself");
}

}  // namespace geryon::ai
