#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace geryon::changeset {

/// A field's value: whatever JSON can hold, and bytes.
class Value {
 public:
  using Bytes = std::vector<std::uint8_t>;
  using List = std::vector<Value>;
  using Member = std::pair<std::string, Value>;
  using Object = std::vector<Member>;
  /// In the order of the alternatives, which the binary encoding writes as its tag.
  enum class Kind : std::uint8_t { Null, Bool, Int, UInt, Real, Text, Bytes, List, Object };

  Value() = default;
  [[nodiscard]] static Value boolean(bool b) { return Value(b); }
  [[nodiscard]] static Value integer(std::int64_t v) { return Value(v); }
  /// A number past what an int64 holds; anything smaller is kept as an integer.
  [[nodiscard]] static Value unsigned_integer(std::uint64_t v);
  [[nodiscard]] static Value real(double v) { return Value(v); }
  [[nodiscard]] static Value text(std::string s) { return Value(std::move(s)); }
  [[nodiscard]] static Value bytes(Bytes b) { return Value(std::move(b)); }
  [[nodiscard]] static Value list(List l) { return Value(std::move(l)); }
  [[nodiscard]] static Value object(Object o) { return Value(std::move(o)); }

  [[nodiscard]] Kind kind() const { return static_cast<Kind>(v_.index()); }
  [[nodiscard]] bool is_null() const { return kind() == Kind::Null; }
  [[nodiscard]] const bool* as_bool() const { return std::get_if<bool>(&v_); }
  /// An integer, or an unsigned one that fits.
  [[nodiscard]] std::optional<std::int64_t> as_int() const;
  /// An unsigned integer, or an integer that isn't negative.
  [[nodiscard]] std::optional<std::uint64_t> as_uint() const;
  /// Any number.
  [[nodiscard]] std::optional<double> as_real() const;
  [[nodiscard]] const std::string* as_text() const { return std::get_if<std::string>(&v_); }
  [[nodiscard]] const Bytes* as_bytes() const { return std::get_if<Bytes>(&v_); }
  [[nodiscard]] const List* as_list() const { return std::get_if<List>(&v_); }
  [[nodiscard]] const Object* as_object() const { return std::get_if<Object>(&v_); }
  /// A member of an object by its key; null if this isn't an object or has no such key.
  [[nodiscard]] const Value* find(std::string_view key) const;

  bool operator==(const Value& other) const { return v_ == other.v_; }

 private:
  template <typename T>
    requires(!std::is_same_v<std::remove_cvref_t<T>, Value>)
  explicit Value(T&& v) : v_(std::forward<T>(v)) {}

  std::variant<std::monostate, bool, std::int64_t, std::uint64_t, double, std::string, Bytes, List, Object> v_;
};

/// The member of `object` called `key`, if it has one.
[[nodiscard]] const Value* find_member(const Value::Object& object, std::string_view key);

/// Lower-case hex, two digits a byte.
[[nodiscard]] std::string to_hex(const Value::Bytes& bytes);
/// The bytes of an even run of hex digits, either case; nothing if it isn't one.
[[nodiscard]] std::optional<Value::Bytes> from_hex(std::string_view text);

}  // namespace geryon::changeset
