#pragma once

// The parts of java.lang and java.util Ghidra's PreProcessor and CParser lean on, with Java's
// semantics: String operations on UTF-16 text, Double.parseDouble's grammar,
// BigInteger's arithmetic and Hashtable's iteration order.

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::cparse::jlang {

using jstring = std::u16string;
using jview = std::u16string_view;

constexpr std::ptrdiff_t npos = -1;

/// UTF-8 as a Java String, and back (as a PrintStream writes it).
[[nodiscard]] jstring from_utf8(std::string_view s);
[[nodiscard]] std::string to_utf8(jview s);

/// String.trim: chars up to ' ' off both ends.
[[nodiscard]] jstring trim(jview s);
/// String.strip: Character.isWhitespace off both ends.
[[nodiscard]] jstring strip(jview s);
[[nodiscard]] inline bool starts_with(jview s, jview p) { return s.starts_with(p); }
[[nodiscard]] inline bool ends_with(jview s, jview p) { return s.ends_with(p); }
/// indexOf / lastIndexOf, -1 when absent; from as Java clamps it.
[[nodiscard]] std::ptrdiff_t index_of(jview s, jview what, std::ptrdiff_t from = 0);
[[nodiscard]] std::ptrdiff_t index_of(jview s, char16_t c, std::ptrdiff_t from = 0);
[[nodiscard]] std::ptrdiff_t last_index_of(jview s, jview what, std::ptrdiff_t from);
[[nodiscard]] std::ptrdiff_t last_index_of(jview s, jview what);
[[nodiscard]] std::ptrdiff_t last_index_of(jview s, char16_t c);
/// substring(begin, end) / substring(begin).
[[nodiscard]] jstring substring(jview s, std::ptrdiff_t begin, std::ptrdiff_t end);
[[nodiscard]] jstring substring(jview s, std::ptrdiff_t begin);
/// String.replace(CharSequence, CharSequence).
[[nodiscard]] jstring replace(jview s, jview target, jview replacement);
/// toLowerCase() / toUpperCase() in an English locale.
[[nodiscard]] jstring to_lower(jview s);
[[nodiscard]] jstring to_upper(jview s);
/// compareToIgnoreCase / compareTo.
[[nodiscard]] int compare_to_ignore_case(jview a, jview b);
[[nodiscard]] int compare_to(jview a, jview b);
/// String.hashCode.
[[nodiscard]] std::int32_t hash_code(jview s);
/// Character.isWhitespace on a UTF-16 char.
[[nodiscard]] bool is_whitespace(char16_t c);

/// Integer.parseInt / Long.parseLong; none where Java throws NumberFormatException.
[[nodiscard]] std::optional<std::int32_t> parse_int(jview s, int radix = 10);
[[nodiscard]] std::optional<std::int64_t> parse_long(jview s, int radix = 10);
/// Double.parseDouble: Java's grammar (whitespace trimmed, a sign, NaN, Infinity, hexadecimal
/// with a binary exponent, an f/F/d/D suffix), correctly rounded; none where Java throws.
[[nodiscard]] std::optional<double> parse_double(jview s);
/// Double.compareTo: -0.0 below 0.0, NaN above everything and equal to itself.
[[nodiscard]] int double_compare(double a, double b);

/// A java.lang.RuntimeException nothing on the preprocessor's way catches, so that it ends the
/// preprocessing where Java's would (CParserUtils catches it as a Throwable).
struct RuntimeException {
  jstring message;
};
/// java.lang.ArithmeticException, one of them.
struct ArithmeticException : RuntimeException {};

/// java.math.BigInteger, for what the preprocessor's #if arithmetic does with it.
class BigInteger {
 public:
  BigInteger() = default;
  static BigInteger of(std::int64_t v);
  /// new BigInteger(s, radix); none where Java throws NumberFormatException.
  static std::optional<BigInteger> parse(jview s, int radix = 10);

  [[nodiscard]] BigInteger add(const BigInteger& o) const;
  [[nodiscard]] BigInteger subtract(const BigInteger& o) const { return add(o.negate()); }
  [[nodiscard]] BigInteger multiply(const BigInteger& o) const;
  [[nodiscard]] BigInteger negate() const;
  [[nodiscard]] BigInteger and_(const BigInteger& o) const;
  [[nodiscard]] BigInteger or_(const BigInteger& o) const;
  [[nodiscard]] BigInteger xor_(const BigInteger& o) const;
  /// not(): -this - 1.
  [[nodiscard]] BigInteger not_() const { return negate().subtract(of(1)); }
  /// divide: truncated towards zero; ArithmeticException on a zero divisor.
  [[nodiscard]] BigInteger divide(const BigInteger& o) const;
  [[nodiscard]] BigInteger shift_left(std::int32_t n) const;
  [[nodiscard]] BigInteger shift_right(std::int32_t n) const;
  [[nodiscard]] int compare_to(const BigInteger& o) const;
  [[nodiscard]] bool is_zero() const { return mag_.empty(); }
  [[nodiscard]] int signum() const { return mag_.empty() ? 0 : (neg_ ? -1 : 1); }
  [[nodiscard]] jstring to_string() const;
  [[nodiscard]] double double_value() const;
  /// intValue / longValue: the low 32 or 64 bits of the two's complement.
  [[nodiscard]] std::int32_t int_value() const;
  [[nodiscard]] std::int64_t long_value() const;
  friend bool operator==(const BigInteger& a, const BigInteger& b) { return a.neg_ == b.neg_ && a.mag_ == b.mag_; }

 private:
  void normalize();
  [[nodiscard]] std::vector<std::uint32_t> twos(std::size_t words) const;
  static BigInteger from_twos(std::vector<std::uint32_t> w);
  [[nodiscard]] std::size_t bit_length_mag() const;
  bool neg_ = false;
  std::vector<std::uint32_t> mag_;  // little-endian words, no high zero word
};

/// java.util.Hashtable<String, V>'s bucket structure, so that its keys iterate in Java's order:
/// buckets from the last down, each chain newest first; rehashed at 3/4 full to 2n+1 buckets.
template <typename V>
class Hashtable {
 public:
  Hashtable() : table_(11, -1) {}

  V* get(jview key) {
    const auto i = find(key, hash_code(key));
    return i < 0 ? nullptr : &entries_[static_cast<std::size_t>(i)].value;
  }
  [[nodiscard]] bool contains_key(jview key) const { return find(key, hash_code(key)) >= 0; }
  /// put: a key already there keeps its place.
  void put(const jstring& key, V value) {
    const std::int32_t h = hash_code(key);
    if (const auto i = find(key, h); i >= 0) {
      entries_[static_cast<std::size_t>(i)].value = std::move(value);
      return;
    }
    if (count_ >= threshold_) rehash();
    const std::size_t index = bucket(h);
    std::int32_t slot;
    if (!free_.empty()) {
      slot = free_.back();
      free_.pop_back();
      entries_[static_cast<std::size_t>(slot)] = Entry{h, key, std::move(value), table_[index]};
    } else {
      slot = static_cast<std::int32_t>(entries_.size());
      entries_.push_back(Entry{h, key, std::move(value), table_[index]});
    }
    table_[index] = slot;
    ++count_;
  }
  /// remove: the value removed, if the key was there.
  std::optional<V> remove(jview key) {
    const std::int32_t h = hash_code(key);
    const std::size_t index = bucket(h);
    std::int32_t prev = -1;
    for (std::int32_t e = table_[index]; e >= 0; prev = e, e = entries_[static_cast<std::size_t>(e)].next) {
      auto& en = entries_[static_cast<std::size_t>(e)];
      if (en.hash == h && en.key == key) {
        if (prev < 0) {
          table_[index] = en.next;
        } else {
          entries_[static_cast<std::size_t>(prev)].next = en.next;
        }
        std::optional<V> out(std::move(en.value));
        en = Entry{};
        free_.push_back(e);
        --count_;
        return out;
      }
    }
    return std::nullopt;
  }
  [[nodiscard]] std::size_t size() const { return count_; }
  /// keySet().iterator()'s order.
  [[nodiscard]] std::vector<jstring> keys() const {
    std::vector<jstring> out;
    out.reserve(count_);
    for (std::size_t i = table_.size(); i-- > 0;) {
      for (std::int32_t e = table_[i]; e >= 0; e = entries_[static_cast<std::size_t>(e)].next) {
        out.push_back(entries_[static_cast<std::size_t>(e)].key);
      }
    }
    return out;
  }

 private:
  struct Entry {
    std::int32_t hash = 0;
    jstring key;
    V value{};
    std::int32_t next = -1;
  };
  [[nodiscard]] std::size_t bucket(std::int32_t h) const {
    return static_cast<std::size_t>(static_cast<std::uint32_t>(h & 0x7fffffff) % table_.size());
  }
  [[nodiscard]] std::int32_t find(jview key, std::int32_t h) const {
    for (std::int32_t e = table_[bucket(h)]; e >= 0; e = entries_[static_cast<std::size_t>(e)].next) {
      const auto& en = entries_[static_cast<std::size_t>(e)];
      if (en.hash == h && en.key == key) return e;
    }
    return -1;
  }
  void rehash() {
    const std::size_t old_capacity = table_.size();
    std::vector<std::int32_t> old = std::move(table_);
    const std::size_t new_capacity = (old_capacity << 1) + 1;
    table_.assign(new_capacity, -1);
    threshold_ = static_cast<std::size_t>(static_cast<float>(new_capacity) * 0.75F);
    for (std::size_t i = old_capacity; i-- > 0;) {
      for (std::int32_t e = old[i]; e >= 0;) {
        auto& en = entries_[static_cast<std::size_t>(e)];
        const std::int32_t next = en.next;
        const std::size_t index = bucket(en.hash);
        en.next = table_[index];
        table_[index] = e;
        e = next;
      }
    }
  }

  std::vector<std::int32_t> table_;
  std::vector<Entry> entries_;
  std::vector<std::int32_t> free_;
  std::size_t count_ = 0;
  std::size_t threshold_ = 8;
};

}  // namespace geryon::cparse::jlang
