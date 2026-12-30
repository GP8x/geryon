#include "geryon/db/schema.hh"

#include <algorithm>
#include <cstring>

#include "codec.hh"

namespace geryon::db {

namespace {
constexpr std::uint8_t kExtensionIndicator = 0xff;
constexpr int kSparseColumnExtension = 1;
constexpr std::uint8_t kLegacyLongKey = 8;
constexpr std::uint8_t kReservedKind = 0xf;

bool is_base_kind(std::uint8_t k) { return k <= static_cast<std::uint8_t>(FieldKind::Fixed10); }

int kind_length(FieldKind k) {
  switch (k) {
    case FieldKind::Byte:
    case FieldKind::Boolean: return 1;
    case FieldKind::Short: return 2;
    case FieldKind::Int: return 4;
    case FieldKind::Long: return 8;
    case FieldKind::Fixed10: return 10;
    case FieldKind::String:
    case FieldKind::Binary:
    case FieldKind::Index: return 0;
  }
  return 0;
}

std::unexpected<Error> unsupported(std::uint8_t code) {
  constexpr char hex[] = "0123456789abcdef";
  return fail(Errc::Unsupported, std::string("unsupported DB field type 0x") + hex[code >> 4] + hex[code & 0xf]);
}
}  // namespace

std::string_view field_kind_name(FieldKind kind) {
  switch (kind) {
    case FieldKind::Byte: return "byte";
    case FieldKind::Short: return "short";
    case FieldKind::Int: return "int";
    case FieldKind::Long: return "long";
    case FieldKind::String: return "string";
    case FieldKind::Binary: return "binary";
    case FieldKind::Boolean: return "boolean";
    case FieldKind::Fixed10: return "fixed10";
    case FieldKind::Index: return "index";
  }
  return "?";
}

Result<FieldType> FieldType::decode(std::uint8_t code) {
  FieldType t;
  t.code = code;
  const std::uint8_t low = code & 0x0f;
  const std::uint8_t high = code >> 4;
  if (high == 0) {
    if (!is_base_kind(low)) return unsupported(code);
    t.kind = static_cast<FieldKind>(low);
    return t;
  }
  // Index field: the indexed value (any base kind) and a fixed-length primary key.
  if (high == kReservedKind || !is_base_kind(low)) return unsupported(code);
  t.kind = FieldKind::Index;
  t.indexed = static_cast<FieldKind>(low);
  if (high == kLegacyLongKey) {
    t.primary_key = FieldKind::Long;
  } else {
    if (!is_base_kind(high)) return unsupported(code);
    t.primary_key = static_cast<FieldKind>(high);
    if (kind_length(t.primary_key) == 0) {
      return fail(Errc::Unsupported, "index field with a variable-length primary key");
    }
  }
  return t;
}

bool FieldType::is_variable_length() const { return fixed_length() == 0; }

int FieldType::fixed_length() const {
  if (kind != FieldKind::Index) return kind_length(kind);
  const int indexed_length = kind_length(indexed);
  return indexed_length == 0 ? 0 : indexed_length + kind_length(primary_key);
}

std::string FieldType::name() const {
  if (kind != FieldKind::Index) return std::string(field_kind_name(kind));
  return "index(" + std::string(field_kind_name(indexed)) + "," + std::string(field_kind_name(primary_key)) +
         ((code >> 4) == kLegacyLongKey ? ",legacy)" : ")");
}

Result<Schema> Schema::decode(int version, std::uint8_t key_type, std::span<const std::byte> encoded,
                              std::string_view packed_names) {
  Schema s;
  s.version = version;
  auto key = FieldType::decode(key_type);
  if (!key) return std::unexpected(key.error());
  s.key = *key;

  std::vector<std::string> names;
  for (std::size_t start = 0; start <= packed_names.size();) {
    std::size_t end = packed_names.find(';', start);
    if (end == std::string_view::npos) end = packed_names.size();
    if (end > start) names.emplace_back(packed_names.substr(start, end - start));
    start = end + 1;
  }
  if (names.empty()) return fail(Errc::Parse, "schema has no key name");
  s.key_name = std::move(names.front());

  std::size_t i = 0;
  int fixed = 0;
  while (i < encoded.size()) {
    const auto b = static_cast<std::uint8_t>(encoded[i++]);
    if (b == kExtensionIndicator) break;
    auto t = FieldType::decode(b);
    if (!t) return std::unexpected(t.error());
    if (t->is_variable_length()) s.variable_length = true;
    fixed += t->fixed_length();
    s.columns.push_back(Column{.name = {}, .type = *t, .sparse = false});
  }
  // Extensions. A sparse list runs to the next 0xFF or the end; as in Java, that 0xFF is
  // then read as the next extension type, which no extension uses.
  std::vector<int> sparse;
  while (i < encoded.size()) {
    const int extension = static_cast<std::int8_t>(encoded[i++]);
    if (extension != kSparseColumnExtension) {
      return fail(Errc::Unsupported, "unsupported schema field extension " + std::to_string(extension));
    }
    std::vector<int> columns;
    while (i < encoded.size() && static_cast<std::uint8_t>(encoded[i]) != kExtensionIndicator) {
      columns.push_back(static_cast<std::int8_t>(encoded[i++]));
    }
    // Each list replaces the previous one, as Java's initializeSparseColumnSet does.
    if (!columns.empty()) sparse = std::move(columns);
  }
  for (int c : sparse) {
    if (c < 0 || static_cast<std::size_t>(c) >= s.columns.size()) {
      return fail(Errc::Parse, "sparse column " + std::to_string(c) + " out of range");
    }
    if (s.columns[static_cast<std::size_t>(c)].sparse) return fail(Errc::Parse, "duplicate sparse column");
    s.columns[static_cast<std::size_t>(c)].sparse = true;
    s.has_sparse = true;
  }
  if (s.has_sparse) s.variable_length = true;
  s.fixed_length = s.variable_length ? 0 : fixed;

  if (names.size() - 1 != s.columns.size()) {
    return fail(Errc::Parse, "schema has " + std::to_string(s.columns.size()) + " columns but " +
                                 std::to_string(names.size() - 1) + " names");
  }
  for (std::size_t c = 0; c < s.columns.size(); ++c) s.columns[c].name = std::move(names[c + 1]);
  return s;
}

namespace detail {

namespace {
Result<std::int64_t> read_base(const Bytes& data, std::int64_t offset, std::int64_t end, FieldKind kind,
                               Value& out) {
  out.kind = kind;
  out.null = false;
  auto need = [&](std::int64_t n) -> Result<void> {
    if (offset < 0 || n < 0 || n > end - offset) {
      return fail(Errc::Parse, "field at offset " + std::to_string(offset) + " runs past its record");
    }
    return {};
  };
  switch (kind) {
    case FieldKind::Byte:
    case FieldKind::Boolean: {
      if (auto r = need(1); !r) return std::unexpected(r.error());
      out.integer = kind == FieldKind::Byte ? *data.i8(offset) : static_cast<std::int64_t>(*data.u8(offset));
      return offset + 1;
    }
    case FieldKind::Short:
      if (auto r = need(2); !r) return std::unexpected(r.error());
      out.integer = *data.i16(offset);
      return offset + 2;
    case FieldKind::Int:
      if (auto r = need(4); !r) return std::unexpected(r.error());
      out.integer = *data.i32(offset);
      return offset + 4;
    case FieldKind::Long:
      if (auto r = need(8); !r) return std::unexpected(r.error());
      out.integer = *data.i64(offset);
      return offset + 8;
    case FieldKind::Fixed10: {
      if (auto r = need(10); !r) return std::unexpected(r.error());
      auto s = *data.slice(offset, 10);
      out.bytes.assign(reinterpret_cast<const char*>(s.data()), s.size());
      return offset + 10;
    }
    case FieldKind::String:
    case FieldKind::Binary: {
      if (auto r = need(4); !r) return std::unexpected(r.error());
      const std::int32_t len = *data.i32(offset);
      offset += 4;
      if (len < 0) {
        out.null = true;
        out.bytes.clear();
        return offset;
      }
      if (auto r = need(len); !r) return std::unexpected(r.error());
      auto s = *data.slice(offset, len);
      out.bytes.assign(reinterpret_cast<const char*>(s.data()), s.size());
      return offset + len;
    }
    case FieldKind::Index: break;
  }
  return fail(Errc::Internal, "index kind passed to read_base");
}
}  // namespace

Result<std::int64_t> read_value(const Bytes& data, std::int64_t offset, std::int64_t end, const FieldType& type,
                                Value& out) {
  if (type.kind != FieldKind::Index) {
    out.index.clear();
    return read_base(data, offset, end, type.kind, out);
  }
  out.kind = FieldKind::Index;
  out.null = false;
  out.integer = 0;
  out.bytes.clear();
  out.index.resize(2);
  auto next = read_base(data, offset, end, type.indexed, out.index[0]);
  if (!next) return next;
  return read_base(data, *next, end, type.primary_key, out.index[1]);
}

Result<void> read_record(const Bytes& data, std::int64_t offset, std::int64_t end, const Schema& schema,
                         Record& out) {
  out.values.resize(schema.columns.size());
  for (std::size_t c = 0; c < schema.columns.size(); ++c) {
    const Column& col = schema.columns[c];
    if (col.sparse) {
      out.values[c] = Value{.kind = col.type.kind, .null = true, .integer = 0, .bytes = {}, .index = {}};
      continue;
    }
    auto next = read_value(data, offset, end, col.type, out.values[c]);
    if (!next) return std::unexpected(next.error());
    offset = *next;
  }
  if (!schema.has_sparse) return {};
  if (offset >= end) return fail(Errc::Parse, "sparse record has no field count");
  // Signed like Java's getByte(): a negative count reads no fields.
  const int count = *data.i8(offset++);
  for (int i = 0; i < count; ++i) {
    if (offset >= end) return fail(Errc::Parse, "sparse record truncated");
    const int c = *data.i8(offset++);
    if (c < 0 || static_cast<std::size_t>(c) >= schema.columns.size()) {
      return fail(Errc::Parse, "sparse field index " + std::to_string(c) + " out of range");
    }
    auto next = read_value(data, offset, end, schema.columns[static_cast<std::size_t>(c)].type,
                           out.values[static_cast<std::size_t>(c)]);
    if (!next) return std::unexpected(next.error());
    offset = *next;
  }
  return {};
}

namespace {

constexpr int kMaxIndexFieldLength = 64;  // IndexField.MAX_INDEX_FIELD_LENGTH

bool stored_as_bytes(FieldKind kind) { return kind == FieldKind::String || kind == FieldKind::Binary; }

std::byte* put_be(std::byte* out, std::uint64_t v, int n) {
  for (int i = n - 1; i >= 0; --i) *out++ = static_cast<std::byte>(v >> (i * 8));
  return out;
}

std::uint64_t get_be(std::span<const std::byte> b, int n) {
  std::uint64_t v = 0;
  for (int i = 0; i < n; ++i) v = (v << 8) | static_cast<std::uint8_t>(b[static_cast<std::size_t>(i)]);
  return v;
}

int base_length(FieldKind kind, const Value& v) {
  if (stored_as_bytes(kind)) return 4 + (v.null ? 0 : static_cast<int>(v.bytes.size()));
  return kind_length(kind);
}

std::byte* write_base(std::byte* out, FieldKind kind, const Value& v) {
  switch (kind) {
    case FieldKind::Byte:
    case FieldKind::Boolean: return put_be(out, static_cast<std::uint64_t>(v.integer), 1);
    case FieldKind::Short: return put_be(out, static_cast<std::uint64_t>(v.integer), 2);
    case FieldKind::Int: return put_be(out, static_cast<std::uint64_t>(v.integer), 4);
    case FieldKind::Long: return put_be(out, static_cast<std::uint64_t>(v.integer), 8);
    case FieldKind::Fixed10:
      std::memcpy(out, v.bytes.data(), 10);
      return out + 10;
    case FieldKind::String:
    case FieldKind::Binary:
      if (v.null) return put_be(out, 0xffffffffU, 4);
      out = put_be(out, v.bytes.size(), 4);
      if (!v.bytes.empty()) std::memcpy(out, v.bytes.data(), v.bytes.size());
      return out + v.bytes.size();
    case FieldKind::Index: break;
  }
  return out;
}

// One code point of well-formed UTF-8 at `i`, advancing it; -1 if it isn't well formed.
std::int32_t next_code_point(std::span<const std::byte> s, std::size_t& i) {
  const auto at = [&](std::size_t n) { return static_cast<std::uint8_t>(s[n]); };
  const std::uint8_t lead = at(i);
  const int extra = lead < 0x80 ? 0 : (lead >> 5) == 6 ? 1 : (lead >> 4) == 14 ? 2 : (lead >> 3) == 30 ? 3 : -1;
  if (extra < 0 || i + static_cast<std::size_t>(extra) >= s.size() + (extra == 0 ? 1 : 0)) return -1;
  std::int32_t cp = extra == 0 ? lead : lead & (0x3f >> extra);
  for (int n = 1; n <= extra; ++n) {
    const std::uint8_t b = at(i + static_cast<std::size_t>(n));
    if ((b & 0xc0) != 0x80) return -1;
    cp = (cp << 6) | (b & 0x3f);
  }
  i += static_cast<std::size_t>(extra) + 1;
  return cp;
}

int compare_bytes(std::span<const std::byte> a, std::span<const std::byte> b) {
  const std::size_t n = std::min(a.size(), b.size());
  const int c = n == 0 ? 0 : std::memcmp(a.data(), b.data(), n);
  if (c != 0) return c;
  return a.size() < b.size() ? -1 : a.size() > b.size() ? 1 : 0;
}

// Java orders strings by UTF-16 code unit. That's code point order, except that supplementary
// characters, whose first unit is a surrogate, sort below U+E000 to U+FFFF.
int compare_utf8(std::span<const std::byte> a, std::span<const std::byte> b) {
  std::size_t i = 0;
  std::size_t j = 0;
  while (i < a.size() && j < b.size()) {
    const std::int32_t x = next_code_point(a, i);
    const std::int32_t y = next_code_point(b, j);
    if (x < 0 || y < 0) return compare_bytes(a, b);
    if (x == y) continue;
    const auto first_unit = [](std::int32_t cp) { return cp < 0x10000 ? cp : 0xd800 + ((cp - 0x10000) >> 10); };
    const std::int32_t ux = first_unit(x);
    const std::int32_t uy = first_unit(y);
    if (ux != uy) return ux < uy ? -1 : 1;
    return x < y ? -1 : 1;
  }
  if (i < a.size()) return 1;
  return j < b.size() ? -1 : 0;
}

int compare_base(FieldKind kind, std::span<const std::byte> a, std::span<const std::byte> b) {
  const auto sign = [](auto x, auto y) { return x < y ? -1 : x > y ? 1 : 0; };
  switch (kind) {
    case FieldKind::Byte: return sign(static_cast<std::int8_t>(get_be(a, 1)), static_cast<std::int8_t>(get_be(b, 1)));
    case FieldKind::Boolean: return sign(static_cast<std::int8_t>(get_be(a, 1)), static_cast<std::int8_t>(get_be(b, 1)));
    case FieldKind::Short: return sign(static_cast<std::int16_t>(get_be(a, 2)), static_cast<std::int16_t>(get_be(b, 2)));
    case FieldKind::Int: return sign(static_cast<std::int32_t>(get_be(a, 4)), static_cast<std::int32_t>(get_be(b, 4)));
    case FieldKind::Long: return sign(static_cast<std::int64_t>(get_be(a, 8)), static_cast<std::int64_t>(get_be(b, 8)));
    case FieldKind::Fixed10: return compare_bytes(a.first(10), b.first(10));
    case FieldKind::String:
    case FieldKind::Binary: {
      const auto la = static_cast<std::int32_t>(get_be(a, 4));
      const auto lb = static_cast<std::int32_t>(get_be(b, 4));
      if (la < 0 || lb < 0) return la < 0 ? (lb < 0 ? 0 : -1) : 1;
      const auto sa = a.subspan(4, static_cast<std::size_t>(la));
      const auto sb = b.subspan(4, static_cast<std::size_t>(lb));
      return kind == FieldKind::String ? compare_utf8(sa, sb) : compare_bytes(sa, sb);
    }
    case FieldKind::Index: break;
  }
  return 0;
}

// StringField.truncate cuts to `limit` UTF-16 code units, BinaryField.truncate to bytes.
Value truncated(FieldKind kind, const Value& v) {
  Value out = v;
  constexpr int kLimit = kMaxIndexFieldLength - 4;
  if (v.null) return out;
  if (kind == FieldKind::Binary) {
    if (v.bytes.size() > static_cast<std::size_t>(kLimit)) out.bytes.resize(kLimit);
    return out;
  }
  const std::span<const std::byte> s = std::as_bytes(std::span(v.bytes));
  std::size_t i = 0;
  int units = 0;
  while (i < s.size()) {
    const std::size_t start = i;
    const std::int32_t cp = next_code_point(s, i);
    if (cp < 0) {
      out.bytes.resize(std::min<std::size_t>(start, out.bytes.size()));
      return out;
    }
    const int width = cp < 0x10000 ? 1 : 2;
    if (units + width > kLimit) {
      // Java cuts between the surrogates, leaving a lone one that encodes as '?'.
      out.bytes.resize(start);
      if (units < kLimit) out.bytes.push_back('?');
      return out;
    }
    units += width;
  }
  return out;
}

}  // namespace

int value_length(const FieldType& type, const Value& v) {
  if (type.kind != FieldKind::Index) return base_length(type.kind, v);
  return base_length(type.indexed, v.index.at(0)) + base_length(type.primary_key, v.index.at(1));
}

std::byte* write_value(std::byte* out, const FieldType& type, const Value& v) {
  if (type.kind != FieldKind::Index) return write_base(out, type.kind, v);
  out = write_base(out, type.indexed, v.index.at(0));
  return write_base(out, type.primary_key, v.index.at(1));
}

int record_length(const Schema& schema, const Record& record) {
  int length = schema.has_sparse ? 1 : 0;
  for (std::size_t c = 0; c < schema.columns.size(); ++c) {
    const Column& col = schema.columns[c];
    if (col.sparse) {
      if (!record.values[c].null) length += value_length(col.type, record.values[c]) + 1;
    } else {
      length += value_length(col.type, record.values[c]);
    }
  }
  return length;
}

void write_record(std::byte* out, const Schema& schema, const Record& record) {
  for (std::size_t c = 0; c < schema.columns.size(); ++c) {
    if (!schema.columns[c].sparse) out = write_value(out, schema.columns[c].type, record.values[c]);
  }
  if (!schema.has_sparse) return;
  std::byte* count = out++;
  int written = 0;
  for (std::size_t c = 0; c < schema.columns.size(); ++c) {
    if (!schema.columns[c].sparse || record.values[c].null) continue;
    *out++ = static_cast<std::byte>(c);
    out = write_value(out, schema.columns[c].type, record.values[c]);
    ++written;
  }
  *count = static_cast<std::byte>(written);
}

std::string encode_value(const FieldType& type, const Value& v) {
  std::string out(static_cast<std::size_t>(value_length(type, v)), '\0');
  write_value(reinterpret_cast<std::byte*>(out.data()), type, v);
  return out;
}

Result<void> check_value(const FieldType& type, const Value& v) {
  const auto check_base = [](FieldKind kind, const Value& value) -> Result<void> {
    if (kind == FieldKind::Fixed10 && value.bytes.size() != 10) {
      return fail(Errc::InvalidArgument, "a fixed10 value needs 10 bytes");
    }
    if (stored_as_bytes(kind) && value.bytes.size() > 0x7fffffffU) return fail(Errc::InvalidArgument, "value too long");
    return {};
  };
  if (type.kind != FieldKind::Index) return check_base(type.kind, v);
  if (v.index.size() != 2) return fail(Errc::InvalidArgument, "an index value has an indexed value and a key");
  if (auto r = check_base(type.indexed, v.index[0]); !r) return r;
  return check_base(type.primary_key, v.index[1]);
}

std::string encode_index_key(const FieldType& key_type, const Value& indexed, const Value& primary_key) {
  Value key;
  key.kind = FieldKind::Index;
  const bool cut = stored_as_bytes(key_type.indexed) && base_length(key_type.indexed, indexed) >= kMaxIndexFieldLength;
  key.index = {cut ? truncated(key_type.indexed, indexed) : indexed, primary_key};
  return encode_value(key_type, key);
}

Result<int> stored_length(const FieldType& type, std::span<const std::byte> data) {
  const auto base = [&](FieldKind kind, std::size_t at) -> Result<int> {
    int n = kind_length(kind);
    if (stored_as_bytes(kind)) {
      if (at + 4 > data.size()) return fail(Errc::Parse, "stored field runs past its buffer");
      const auto len = static_cast<std::int32_t>(get_be(data.subspan(at), 4));
      n = 4 + std::max(len, 0);
      if (len > 0x7fffff00) return fail(Errc::Parse, "stored field runs past its buffer");
    }
    if (at + static_cast<std::size_t>(n) > data.size()) return fail(Errc::Parse, "stored field runs past its buffer");
    return n;
  };
  if (type.kind != FieldKind::Index) return base(type.kind, 0);
  auto first = base(type.indexed, 0);
  if (!first) return first;
  auto second = base(type.primary_key, static_cast<std::size_t>(*first));
  if (!second) return second;
  return *first + *second;
}

int compare_stored(const FieldType& type, std::span<const std::byte> a, std::span<const std::byte> b) {
  if (type.kind != FieldKind::Index) return compare_base(type.kind, a, b);
  const FieldType indexed{.kind = type.indexed, .indexed = FieldKind::Long, .primary_key = FieldKind::Long, .code = 0};
  const auto la = static_cast<std::size_t>(*stored_length(indexed, a));
  const auto lb = static_cast<std::size_t>(*stored_length(indexed, b));
  const int c = compare_base(type.indexed, a.first(la), b.first(lb));
  if (c != 0) return c;
  return compare_base(type.primary_key, a.subspan(la), b.subspan(lb));
}

}  // namespace detail

}  // namespace geryon::db
