// The binary form: what a worker sends back. A key table, then the items, every value
// tagged with its kind, so the decoder needs no schema and a hostile one can only fail.

#include <cmath>
#include <bit>
#include <cstring>
#include <map>

#include "geryon/changeset/changeset.hh"

namespace geryon::changeset {

namespace {

constexpr std::uint8_t kMagic[] = {'G', 'Y', 'C', 'S'};
constexpr std::uint8_t kVersion = 1;
constexpr int kMostDepth = 64;  // lists and objects inside each other

enum ItemFlag : std::uint8_t { kHasN = 1, kHasRationale = 2, kHasConfidence = 4, kHasExpect = 8 };

class Writer {
 public:
  void byte(std::uint8_t b) { out_.push_back(b); }
  void varint(std::uint64_t v) {
    while (v >= 0x80) {
      out_.push_back(static_cast<std::uint8_t>(v | 0x80));
      v >>= 7;
    }
    out_.push_back(static_cast<std::uint8_t>(v));
  }
  void signed_varint(std::int64_t v) { varint((static_cast<std::uint64_t>(v) << 1) ^ static_cast<std::uint64_t>(v >> 63)); }
  void raw(const void* data, std::size_t size) {
    const auto* p = static_cast<const std::uint8_t*>(data);
    out_.insert(out_.end(), p, p + size);
  }
  void text(std::string_view s) {
    varint(s.size());
    raw(s.data(), s.size());
  }
  void real(double d) {
    const auto bits = std::bit_cast<std::uint64_t>(d);
    for (int i = 0; i < 8; ++i) byte(static_cast<std::uint8_t>(bits >> (8 * i)));
  }
  std::vector<std::uint8_t>& out() { return out_; }

 private:
  std::vector<std::uint8_t> out_;
};

class Keys {
 public:
  void collect(std::string_view key) { ids_.try_emplace(std::string(key), 0); }
  void collect(const Value& v) {
    if (const auto* list = v.as_list()) {
      for (const Value& e : *list) collect(e);
    } else if (const auto* object = v.as_object()) {
      collect(*object);
    }
  }
  void collect(const Value::Object& object) {
    for (const auto& [k, v] : object) {
      collect(k);
      collect(v);
    }
  }
  void number() {
    std::uint64_t next = 0;
    for (auto& [key, id] : ids_) id = next++;
  }
  [[nodiscard]] std::uint64_t id(const std::string& key) const { return ids_.at(key); }
  [[nodiscard]] const std::map<std::string, std::uint64_t>& all() const { return ids_; }

 private:
  std::map<std::string, std::uint64_t> ids_;
};

void write_value(Writer& w, const Keys& keys, const Value& v);

void write_object(Writer& w, const Keys& keys, const Value::Object& object) {
  w.varint(object.size());
  for (const auto& [k, v] : object) {
    w.varint(keys.id(k));
    write_value(w, keys, v);
  }
}

void write_value(Writer& w, const Keys& keys, const Value& v) {
  w.byte(static_cast<std::uint8_t>(v.kind()));
  switch (v.kind()) {
    case Value::Kind::Null:
      break;
    case Value::Kind::Bool:
      w.byte(*v.as_bool() ? 1 : 0);
      break;
    case Value::Kind::Int:
      w.signed_varint(*v.as_int());
      break;
    case Value::Kind::UInt:
      w.varint(*v.as_uint());
      break;
    case Value::Kind::Real:
      w.real(*v.as_real());
      break;
    case Value::Kind::Text:
      w.text(*v.as_text());
      break;
    case Value::Kind::Bytes:
      w.varint(v.as_bytes()->size());
      w.raw(v.as_bytes()->data(), v.as_bytes()->size());
      break;
    case Value::Kind::List:
      w.varint(v.as_list()->size());
      for (const Value& e : *v.as_list()) write_value(w, keys, e);
      break;
    case Value::Kind::Object:
      write_object(w, keys, *v.as_object());
      break;
  }
}

class Reader {
 public:
  explicit Reader(std::span<const std::uint8_t> data) : data_(data) {}

  [[nodiscard]] bool done() const { return at_ == data_.size(); }
  [[nodiscard]] std::size_t left() const { return data_.size() - at_; }

  Result<std::uint8_t> byte() {
    if (at_ >= data_.size()) return truncated();
    return data_[at_++];
  }
  Result<std::uint64_t> varint() {
    std::uint64_t v = 0;
    for (int shift = 0; shift < 64; shift += 7) {
      auto b = byte();
      if (!b) return std::unexpected(b.error());
      v |= static_cast<std::uint64_t>(*b & 0x7f) << shift;
      if ((*b & 0x80) == 0) {
        if (shift == 63 && *b > 1) break;
        return v;
      }
    }
    return fail(Errc::Parse, "a number runs past 64 bits");
  }
  Result<std::int64_t> signed_varint() {
    auto u = varint();
    if (!u) return std::unexpected(u.error());
    return static_cast<std::int64_t>((*u >> 1) ^ (~(*u & 1) + 1));
  }
  /// A count of things each taking at least `each` bytes, which can't be more than what's left.
  Result<std::size_t> count(std::size_t each) {
    auto n = varint();
    if (!n) return std::unexpected(n.error());
    if (*n > left() / each) return truncated();
    return static_cast<std::size_t>(*n);
  }
  Result<std::span<const std::uint8_t>> span(std::size_t size) {
    if (size > left()) return truncated();
    const auto out = data_.subspan(at_, size);
    at_ += size;
    return out;
  }
  Result<std::string> text() {
    auto n = count(1);
    if (!n) return std::unexpected(n.error());
    auto s = span(*n);
    if (!s) return std::unexpected(s.error());
    return std::string(reinterpret_cast<const char*>(s->data()), s->size());
  }
  Result<double> real() {
    auto s = span(8);
    if (!s) return std::unexpected(s.error());
    std::uint64_t bits = 0;
    for (int i = 0; i < 8; ++i) bits |= static_cast<std::uint64_t>((*s)[static_cast<std::size_t>(i)]) << (8 * i);
    // JSON has no such number, nor does a ChangeSet: a NaN would never equal itself read again.
    const double d = std::bit_cast<double>(bits);
    if (!std::isfinite(d)) return fail(Errc::Parse, "a number in a ChangeSet is finite");
    return d;
  }

 private:
  static std::unexpected<Error> truncated() { return fail(Errc::Parse, "the ChangeSet stops short"); }

  std::span<const std::uint8_t> data_;
  std::size_t at_ = 0;
};

Result<Value> read_value(Reader& r, const std::vector<std::string>& keys, int depth);

Result<Value::Object> read_object(Reader& r, const std::vector<std::string>& keys, int depth) {
  auto n = r.count(2);
  if (!n) return std::unexpected(n.error());
  Value::Object out;
  out.reserve(*n);
  for (std::size_t i = 0; i < *n; ++i) {
    auto key = r.varint();
    if (!key) return std::unexpected(key.error());
    if (*key >= keys.size()) return fail(Errc::Parse, "a key that isn't in the table");
    auto value = read_value(r, keys, depth + 1);
    if (!value) return std::unexpected(value.error());
    out.emplace_back(keys[static_cast<std::size_t>(*key)], std::move(*value));
  }
  return out;
}

Result<Value> read_value(Reader& r, const std::vector<std::string>& keys, int depth) {
  if (depth > kMostDepth) return fail(Errc::Parse, "values nest too deep");
  auto tag = r.byte();
  if (!tag) return std::unexpected(tag.error());
  switch (static_cast<Value::Kind>(*tag)) {
    case Value::Kind::Null:
      return Value{};
    case Value::Kind::Bool: {
      auto b = r.byte();
      if (!b) return std::unexpected(b.error());
      if (*b > 1) return fail(Errc::Parse, "a boolean that's neither");
      return Value::boolean(*b == 1);
    }
    case Value::Kind::Int: {
      auto v = r.signed_varint();
      if (!v) return std::unexpected(v.error());
      return Value::integer(*v);
    }
    case Value::Kind::UInt: {
      auto v = r.varint();
      if (!v) return std::unexpected(v.error());
      return Value::unsigned_integer(*v);
    }
    case Value::Kind::Real: {
      auto v = r.real();
      if (!v) return std::unexpected(v.error());
      return Value::real(*v);
    }
    case Value::Kind::Text: {
      auto v = r.text();
      if (!v) return std::unexpected(v.error());
      return Value::text(std::move(*v));
    }
    case Value::Kind::Bytes: {
      auto n = r.count(1);
      if (!n) return std::unexpected(n.error());
      auto s = r.span(*n);
      if (!s) return std::unexpected(s.error());
      return Value::bytes(Value::Bytes(s->begin(), s->end()));
    }
    case Value::Kind::List: {
      auto n = r.count(1);
      if (!n) return std::unexpected(n.error());
      Value::List out;
      out.reserve(*n);
      for (std::size_t i = 0; i < *n; ++i) {
        auto e = read_value(r, keys, depth + 1);
        if (!e) return std::unexpected(e.error());
        out.push_back(std::move(*e));
      }
      return Value::list(std::move(out));
    }
    case Value::Kind::Object: {
      auto o = read_object(r, keys, depth);
      if (!o) return std::unexpected(o.error());
      return Value::object(std::move(*o));
    }
  }
  return fail(Errc::Parse, "a value of no kind");
}

}  // namespace

bool is_encoded(std::span<const std::uint8_t> data) { return data.size() >= sizeof kMagic && std::memcmp(data.data(), kMagic, sizeof kMagic) == 0; }

std::vector<std::uint8_t> encode(const ChangeSet& changes) {
  Keys keys;
  for (const Item& item : changes.items) {
    keys.collect(item.op);
    keys.collect(item.fields);
    keys.collect(item.expect);
  }
  keys.number();
  Writer w;
  w.raw(kMagic, sizeof kMagic);
  w.byte(kVersion);
  w.varint(keys.all().size());
  for (const auto& [key, id] : keys.all()) w.text(key);
  w.text(changes.label);
  w.text(changes.origin);
  w.varint(changes.items.size());
  for (const Item& item : changes.items) {
    w.varint(keys.id(item.op));
    const std::uint8_t flags = (item.n ? kHasN : 0) | (item.rationale.empty() ? 0 : kHasRationale) | (item.confidence ? kHasConfidence : 0) | (item.expect.empty() ? 0 : kHasExpect);
    w.byte(flags);
    w.byte(static_cast<std::uint8_t>(item.source));
    if (item.n) w.signed_varint(*item.n);
    if (!item.rationale.empty()) w.text(item.rationale);
    if (item.confidence) w.real(*item.confidence);
    if (!item.expect.empty()) write_object(w, keys, item.expect);
    write_object(w, keys, item.fields);
  }
  return std::move(w.out());
}

Result<ChangeSet> decode(std::span<const std::uint8_t> data) {
  if (!is_encoded(data)) return fail(Errc::Parse, "not a ChangeSet");
  Reader r(data.subspan(sizeof kMagic));
  auto version = r.byte();
  if (!version) return std::unexpected(version.error());
  if (*version != kVersion) return fail(Errc::Unsupported, "a ChangeSet of version " + std::to_string(*version));
  auto key_count = r.count(1);
  if (!key_count) return std::unexpected(key_count.error());
  std::vector<std::string> keys;
  keys.reserve(*key_count);
  for (std::size_t i = 0; i < *key_count; ++i) {
    auto key = r.text();
    if (!key) return std::unexpected(key.error());
    keys.push_back(std::move(*key));
  }
  ChangeSet out;
  auto label = r.text();
  if (!label) return std::unexpected(label.error());
  out.label = std::move(*label);
  auto origin = r.text();
  if (!origin) return std::unexpected(origin.error());
  out.origin = std::move(*origin);
  auto items = r.count(4);
  if (!items) return std::unexpected(items.error());
  out.items.reserve(*items);
  for (std::size_t i = 0; i < *items; ++i) {
    Item item;
    auto op = r.varint();
    if (!op) return std::unexpected(op.error());
    if (*op >= keys.size()) return fail(Errc::Parse, "an op that isn't in the table");
    item.op = keys[static_cast<std::size_t>(*op)];
    auto flags = r.byte();
    if (!flags) return std::unexpected(flags.error());
    if ((*flags & ~(kHasN | kHasRationale | kHasConfidence | kHasExpect)) != 0) return fail(Errc::Parse, "an item with flags this Geryon doesn't know");
    auto source = r.byte();
    if (!source) return std::unexpected(source.error());
    if (*source > static_cast<std::uint8_t>(Source::Ai)) return fail(Errc::Parse, "an item with no such source");
    item.source = static_cast<Source>(*source);
    if ((*flags & kHasN) != 0) {
      auto n = r.signed_varint();
      if (!n) return std::unexpected(n.error());
      item.n = *n;
    }
    if ((*flags & kHasRationale) != 0) {
      auto text = r.text();
      if (!text) return std::unexpected(text.error());
      item.rationale = std::move(*text);
    }
    if ((*flags & kHasConfidence) != 0) {
      auto c = r.real();
      if (!c) return std::unexpected(c.error());
      item.confidence = *c;
    }
    if ((*flags & kHasExpect) != 0) {
      auto expect = read_object(r, keys, 0);
      if (!expect) return std::unexpected(expect.error());
      item.expect = std::move(*expect);
    }
    auto fields = read_object(r, keys, 0);
    if (!fields) return std::unexpected(fields.error());
    item.fields = std::move(*fields);
    out.items.push_back(std::move(item));
  }
  if (!r.done()) return fail(Errc::Parse, "something follows the ChangeSet");
  return out;
}

}  // namespace geryon::changeset
