#pragma once

// What the assembler port needs of Java: its integer arithmetic (shift counts taken
// modulo the width, wrapping, signed bytes), its hash codes, the iteration order of its hashed
// collections, and its throwables. Ghidra's SleighAssembler decides results by all of them.

#include <bit>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace geryon::assembler {

// --- long and int arithmetic ---------------------------------------------------------------

/// `x << n` on a Java long: the count taken modulo 64.
[[nodiscard]] constexpr std::int64_t jshl(std::int64_t x, std::int64_t n) {
  return static_cast<std::int64_t>(static_cast<std::uint64_t>(x) << (static_cast<std::uint64_t>(n) & 63));
}
/// `x >> n` (arithmetic).
[[nodiscard]] constexpr std::int64_t jsar(std::int64_t x, std::int64_t n) { return x >> (static_cast<std::uint64_t>(n) & 63); }
/// `x >>> n` (logical).
[[nodiscard]] constexpr std::int64_t jshr(std::int64_t x, std::int64_t n) {
  return static_cast<std::int64_t>(static_cast<std::uint64_t>(x) >> (static_cast<std::uint64_t>(n) & 63));
}
/// The same on a Java int.
[[nodiscard]] constexpr std::int32_t jishl(std::int32_t x, std::int32_t n) {
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(x) << (static_cast<std::uint32_t>(n) & 31));
}
[[nodiscard]] constexpr std::int32_t jisar(std::int32_t x, std::int32_t n) { return x >> (static_cast<std::uint32_t>(n) & 31); }
[[nodiscard]] constexpr std::int32_t jishr(std::int32_t x, std::int32_t n) {
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(x) >> (static_cast<std::uint32_t>(n) & 31));
}
/// Wrapping long arithmetic.
[[nodiscard]] constexpr std::int64_t jadd(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) + static_cast<std::uint64_t>(b)); }
[[nodiscard]] constexpr std::int64_t jsub(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) - static_cast<std::uint64_t>(b)); }
[[nodiscard]] constexpr std::int64_t jmul(std::int64_t a, std::int64_t b) { return static_cast<std::int64_t>(static_cast<std::uint64_t>(a) * static_cast<std::uint64_t>(b)); }
[[nodiscard]] constexpr std::int64_t jneg(std::int64_t a) { return static_cast<std::int64_t>(0 - static_cast<std::uint64_t>(a)); }
/// Wrapping int arithmetic.
[[nodiscard]] constexpr std::int32_t jiadd(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }
[[nodiscard]] constexpr std::int32_t jimul(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) * static_cast<std::uint32_t>(b)); }
/// `h = 31 * h + x`, as Java's hash codes fold.
[[nodiscard]] constexpr std::int32_t jfold(std::int32_t h, std::int32_t x) { return jiadd(jimul(31, h), x); }
/// Long.numberOfTrailingZeros, numberOfLeadingZeros, bitCount (64 for 0).
[[nodiscard]] constexpr int jntz(std::int64_t x) { return std::countr_zero(static_cast<std::uint64_t>(x)); }
[[nodiscard]] constexpr int jnlz(std::int64_t x) { return std::countl_zero(static_cast<std::uint64_t>(x)); }
[[nodiscard]] constexpr int jbitcount(std::int64_t x) { return std::popcount(static_cast<std::uint64_t>(x)); }

// --- hash codes ------------------------------------------------------------------------------

/// String.hashCode over UTF-16 code units.
[[nodiscard]] std::int32_t java_hash(std::u16string_view s);
/// String.hashCode of ASCII or UTF-8 text, decoded to UTF-16 first.
[[nodiscard]] std::int32_t java_hash(std::string_view s);
/// Long.hashCode.
[[nodiscard]] constexpr std::int32_t java_hash(std::int64_t v) { return static_cast<std::int32_t>(v ^ jshr(v, 32)); }
/// Boolean.hashCode.
[[nodiscard]] constexpr std::int32_t java_hash(bool b) { return b ? 1231 : 1237; }
/// UTF-8 to the UTF-16 Java holds (invalid bytes become U+FFFD).
[[nodiscard]] std::u16string utf16(std::string_view utf8);
/// UTF-16 back to UTF-8.
[[nodiscard]] std::string utf8(std::u16string_view utf16);
/// String.compareTo: UTF-16 code units, a proper prefix first.
[[nodiscard]] int java_compare(std::u16string_view a, std::u16string_view b);
[[nodiscard]] int java_compare(std::string_view a, std::string_view b);

// --- throwables ------------------------------------------------------------------------------

/// Anything Java would throw. What escapes the assembler's API refuses the line.
struct JavaThrowable : std::runtime_error {
  std::string java_class;
  JavaThrowable(std::string cls, const std::string& message) : std::runtime_error(message), java_class(std::move(cls)) {}
};
/// java.lang.Exception and its subclasses: what `catch (Exception e)` takes.
struct JavaException : JavaThrowable {
  using JavaThrowable::JavaThrowable;
};
/// java.lang.Error (AssertionError, StackOverflowError): not taken by `catch (Exception e)`.
struct JavaError : JavaThrowable {
  using JavaThrowable::JavaThrowable;
};
/// SolverException.
struct SolverError : JavaException {
  explicit SolverError(const std::string& message) : JavaException("SolverException", message) {}
  SolverError(std::string cls, const std::string& message) : JavaException(std::move(cls), message) {}
};
/// NeedsBackfillException: a symbol (inst_next) isn't known yet.
struct NeedsBackfill : SolverError {
  std::string symbol;
  explicit NeedsBackfill(std::string sym) : SolverError("NeedsBackfillException", "Needs backfill: " + sym), symbol(std::move(sym)) {}
};
/// UnsupportedOperationException.
struct UnsupportedOp : JavaException {
  explicit UnsupportedOp(const std::string& message) : JavaException("UnsupportedOperationException", message) {}
};
/// ArithmeticException (a division by zero).
struct ArithmeticError : JavaException {
  explicit ArithmeticError(const std::string& message) : JavaException("ArithmeticException", message) {}
};
/// AssertionError.
struct AssertionFailed : JavaError {
  explicit AssertionFailed(const std::string& message) : JavaError("AssertionError", message) {}
};

// --- hashed collections ----------------------------------------------------------------------

/// The capacity a HashMap or HashSet made with `new HashSet<>(Collection c)` of `n` starts at.
[[nodiscard]] int java_capacity_for(std::size_t n);
/// The order Java's HashMap (and so HashSet) iterates entries put in this order, each a new key
/// with this hash, the map made with `initial_capacity`: ascending bucket under the final capacity,
/// ties in insertion order. Throws JavaError if a bucket would become a tree bin (whose order this
/// doesn't model).
[[nodiscard]] std::vector<std::size_t> java_hash_order(const std::vector<std::int32_t>& hashes, int initial_capacity = 16);

/// An insertion-ordered set deduplicated as Java's LinkedHashSet is: an element is new unless an
/// earlier one has the same hash code and is equal.
template <typename T, typename Hash, typename Equal>
class JavaLinkedSet {
 public:
  JavaLinkedSet(Hash hash = {}, Equal equal = {}) : hash_(std::move(hash)), equal_(std::move(equal)) {}
  /// Whether it was new.
  bool add(T value) {
    const std::int32_t h = hash_(value);
    auto [lo, hi] = index_.equal_range(h);
    for (auto it = lo; it != hi; ++it) {
      if (equal_(items_[it->second], value)) return false;
    }
    index_.emplace(h, items_.size());
    items_.push_back(std::move(value));
    return true;
  }
  void absorb(const JavaLinkedSet& that) {
    for (const T& v : that.items_) add(v);
  }
  [[nodiscard]] const std::vector<T>& items() const { return items_; }
  [[nodiscard]] std::size_t size() const { return items_.size(); }
  [[nodiscard]] bool empty() const { return items_.empty(); }
  [[nodiscard]] auto begin() const { return items_.begin(); }
  [[nodiscard]] auto end() const { return items_.end(); }

 private:
  Hash hash_;
  Equal equal_;
  std::vector<T> items_;
  std::unordered_multimap<std::int32_t, std::size_t> index_;
};

/// A HashSet's elements in Java's iteration order: `items` deduplicated (hash and equality) in
/// insertion order, then ordered as java_hash_order says.
template <typename T, typename Hash, typename Equal>
[[nodiscard]] std::vector<T> java_hash_set(const std::vector<T>& items, Hash hash, Equal equal, int initial_capacity = 16) {
  JavaLinkedSet<T, Hash, Equal> unique(hash, equal);
  for (const T& v : items) unique.add(v);
  std::vector<std::int32_t> hashes;
  hashes.reserve(unique.size());
  for (const T& v : unique) hashes.push_back(hash(v));
  std::vector<T> out;
  out.reserve(unique.size());
  for (const std::size_t i : java_hash_order(hashes, initial_capacity)) out.push_back(unique.items()[i]);
  return out;
}

}  // namespace geryon::assembler
