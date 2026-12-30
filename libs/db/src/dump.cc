#include "geryon/db/dump.hh"

#include <algorithm>
#include <span>

#include "geryon/base/hash.hh"
#include "geryon/base/json_line.hh"

namespace geryon::db {

namespace {

constexpr std::size_t kInlineBinary = 64;

std::span<const std::byte> as_span(const std::string& s) { return std::as_bytes(std::span(s.data(), s.size())); }

void value(JsonLine& l, const Value& v, bool full_binary) {
  if (v.null) {
    l.raw("null");
    return;
  }
  switch (v.kind) {
    case FieldKind::Byte:
    case FieldKind::Short:
    case FieldKind::Int:
    case FieldKind::Long:
    case FieldKind::Boolean: l.num(v.integer); return;
    case FieldKind::String:
      if (is_valid_utf8(v.bytes)) {
        l.str(v.bytes);
      } else {
        l.raw("{\"hex\":").str(to_hex(as_span(v.bytes))).raw("}");
      }
      return;
    case FieldKind::Fixed10: l.str(to_hex(as_span(v.bytes))); return;
    case FieldKind::Binary:
      if (full_binary || v.bytes.size() <= kInlineBinary) {
        l.str(to_hex(as_span(v.bytes)));
      } else {
        l.raw("{\"len\":").num(static_cast<std::int64_t>(v.bytes.size())).raw(",\"sha256\":");
        l.str(sha256_hex(as_span(v.bytes))).raw("}");
      }
      return;
    case FieldKind::Index:
      l.raw("[");
      value(l, v.index.at(0), full_binary);
      l.raw(",");
      value(l, v.index.at(1), full_binary);
      l.raw("]");
      return;
  }
}

void field_type(JsonLine& l, std::string_view name, const FieldType& t) {
  l.raw("{\"name\":").str(name).raw(",\"type\":").str(t.name());
}

}  // namespace

bool is_valid_utf8(std::string_view s) {
  const auto* p = reinterpret_cast<const unsigned char*>(s.data());
  const auto* end = p + s.size();
  while (p < end) {
    const unsigned char c = *p;
    if (c < 0x80) {
      ++p;
      continue;
    }
    int n = 0;
    std::uint32_t cp = 0;
    std::uint32_t min = 0;
    if ((c & 0xe0) == 0xc0) {
      n = 1, cp = c & 0x1fu, min = 0x80;
    } else if ((c & 0xf0) == 0xe0) {
      n = 2, cp = c & 0x0fu, min = 0x800;
    } else if ((c & 0xf8) == 0xf0) {
      n = 3, cp = c & 0x07u, min = 0x10000;
    } else {
      return false;
    }
    if (end - p <= n) return false;
    for (int i = 1; i <= n; ++i) {
      if ((p[i] & 0xc0) != 0x80) return false;
      cp = (cp << 6) | (p[i] & 0x3fu);
    }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return false;
    p += n + 1;
  }
  return true;
}

int dump_jsonl(const Database& db, std::FILE* out, const DumpOptions& options) {
  int errors = 0;
  JsonLine l(out);
  const Snapshot& f = db.file();
  const std::vector<int> free_buffers = f.free_buffers();

  l.raw("{").key("t").str("db").key("buffer_size").num(f.buffer_size()).key("buffers").num(f.buffer_count());
  l.key("free").raw("[");
  for (std::size_t i = 0; i < free_buffers.size(); ++i) l.raw(i ? "," : "").num(free_buffers[i]);
  l.raw("]").key("file_params").raw("{");
  bool first = true;
  for (const auto& [name, v] : f.parameters()) {
    if (!first) l.raw(",");
    first = false;
    l.str(name).raw(":").num(v);
  }
  l.raw("}").key("db_params").raw("[");
  for (std::size_t i = 0; i < db.parameters().size(); ++i) l.raw(i ? "," : "").num(db.parameters()[i]);
  l.raw("]").key("database_id").num(db.database_id()).raw("}");
  l.end();

  for (const TableInfo& t : db.tables()) {
    if (!options.tables.empty() && std::ranges::find(options.tables, t.name) == options.tables.end()) continue;
    l.raw("{").key("t").str("table").key("num").num(t.number).key("name").str(t.name);
    l.key("index_column").num(t.indexed_column).key("root").num(t.root_buffer);
    l.key("max_key").num(t.max_key).key("records").num(t.record_count);
    l.key("stored").raw("{").key("key_type").num(t.key_type_code);
    l.key("field_types").str(to_hex(as_span(t.encoded_field_types))).key("field_names").str(t.packed_names).raw("}");
    l.key("schema").raw("{").key("version").num(t.schema.version).key("key");
    field_type(l, t.schema.key_name, t.schema.key);
    l.raw("}").key("columns").raw("[");
    for (std::size_t c = 0; c < t.schema.columns.size(); ++c) {
      const Column& col = t.schema.columns[c];
      l.raw(c ? "," : "");
      field_type(l, col.name, col.type);
      l.raw(",\"sparse\":").raw(col.sparse ? "true" : "false").raw("}");
    }
    l.raw("]}}");
    l.end();
    if (!options.records) continue;

    std::int64_t scanned = 0;
    auto r = db.scan(t, [&](const Record& rec) {
      l.raw("{").key("t").str("rec").key("table").num(t.number).key("key");
      value(l, rec.key, options.full_binary);
      l.key("v").raw("[");
      for (std::size_t c = 0; c < rec.values.size(); ++c) {
        l.raw(c ? "," : "");
        value(l, rec.values[c], options.full_binary);
      }
      l.raw("]}");
      l.end();
      ++scanned;
      return true;
    });
    if (!r) {
      ++errors;
      l.raw("{").key("t").str("error").key("table").num(t.number).key("message").str(r.error().message).raw("}");
      l.end();
    } else if (scanned != t.record_count) {
      ++errors;
      l.raw("{").key("t").str("error").key("table").num(t.number).key("message");
      l.str("scanned " + std::to_string(scanned) + " records, the master table says " + std::to_string(t.record_count));
      l.raw("}");
      l.end();
    }
  }
  if (!options.chained || !options.tables.empty()) return errors;
  for (int id : db.chained_buffers()) {
    auto data = db.read_chained_buffer(id);
    if (!data) {
      ++errors;
      l.raw("{").key("t").str("error").key("chained").num(id).key("message").str(data.error().message).raw("}");
      l.end();
      continue;
    }
    l.raw("{").key("t").str("chained").key("id").num(id).key("length").num(static_cast<std::int64_t>(data->size()));
    l.key("sha256").str(sha256_hex(*data)).raw("}");
    l.end();
  }
  return errors;
}

}  // namespace geryon::db
