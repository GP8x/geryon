// Ghidra DB reader: hand-built buffer files covering every node type, field type,
// sparse records, chained buffers (single, indexed, masked), packed archives and the
// hostile cases (bad headers, cycles, out-of-range offsets).

#include <doctest/doctest.h>

#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "db_builder.hh"
#include "geryon/db/database.hh"
#include "geryon/db/dump.hh"
#include "geryon/db/layout.hh"
#include "geryon/db/packed.hh"
#include "geryon/db/schema.hh"
#include "test_support.hh"

using namespace geryon;
using namespace geryon::db;
using geryon::test::Be;
using geryon::test::FileBuilder;
using geryon::test::TempDir;
using geryon::test::VarEntry;

namespace mask {
#include "xor_mask.inc"  // libs/db/src: the mask Ghidra's ChainedBuffer applies
}  // namespace mask

namespace {

// The stored type codes.
constexpr int kByte = 0, kShort = 1, kInt = 2, kLong = 3, kString = 4, kBinary = 5, kBool = 6, kFixed10 = 7;

std::string types(std::initializer_list<int> codes) {
  std::string s;
  for (int c : codes) s.push_back(static_cast<char>(c));
  return s;
}

struct Built {
  TempDir dir;
  std::filesystem::path path;
};

/// With GERYON_FUZZ_SEED_DIR set, every database built here also becomes a seed for
/// tests/fuzz/db_fuzz (its first byte selects the fuzzer's input mode).
void seed(char mode, const std::string& bytes) {
  const char* dir = std::getenv("GERYON_FUZZ_SEED_DIR");
  if (dir == nullptr || *dir == '\0') return;
  static int n = 0;
  std::filesystem::create_directories(dir);
  std::ofstream(std::filesystem::path(dir) / ("seed-" + std::to_string(n++)), std::ios::binary) << mode << bytes;
}

std::unique_ptr<Built> write(const FileBuilder& fb, std::string_view name = "db.1.gbf") {
  auto b = std::make_unique<Built>();
  b->path = b->dir.path() / name;
  const std::string bytes = fb.build();
  b->dir.write(name, bytes);
  seed('\0', bytes);
  return b;
}

/// A file with DBParms at 0 and a master table leaf at 1 listing `tables`.
FileBuilder with_master(const std::vector<std::string>& tables) {
  FileBuilder fb;
  fb.set(0, test::parms(1));
  std::vector<VarEntry> entries;
  for (std::size_t i = 0; i < tables.size(); ++i) entries.push_back({test::long_key(static_cast<std::int64_t>(i)), tables[i]});
  fb.set(1, test::var_rec_leaf(1, entries));
  return fb;
}

std::vector<Record> scan_all(const Database& db, const TableInfo& t) {
  std::vector<Record> out;
  auto r = db.scan(t, [&](const Record& rec) {
    out.push_back(rec);
    return true;
  });
  REQUIRE_MESSAGE(r.has_value(), (r ? "" : r.error().message));
  return out;
}

}  // namespace

TEST_CASE("field types decode, including index fields") {
  CHECK(FieldType::decode(kLong)->kind == FieldKind::Long);
  CHECK(FieldType::decode(kFixed10)->fixed_length() == 10);
  CHECK(FieldType::decode(kString)->is_variable_length());
  auto idx = FieldType::decode(0x34);  // index of string, long primary key
  REQUIRE(idx);
  CHECK(idx->kind == FieldKind::Index);
  CHECK(idx->indexed == FieldKind::String);
  CHECK(idx->primary_key == FieldKind::Long);
  CHECK(idx->is_variable_length());
  CHECK(idx->name() == "index(string,long)");
  auto legacy = FieldType::decode(0x83);
  REQUIRE(legacy);
  CHECK(legacy->name() == "index(long,long,legacy)");
  CHECK(legacy->fixed_length() == 16);
  CHECK(FieldType::decode(0x73)->fixed_length() == 18);  // long indexed, fixed10 key

  CHECK_FALSE(FieldType::decode(0x08));  // no base type 8
  CHECK_FALSE(FieldType::decode(0x88));  // reserved
  CHECK_FALSE(FieldType::decode(0xf3));  // reserved for schema use
  CHECK_FALSE(FieldType::decode(0x43));  // variable-length primary key
  CHECK_FALSE(FieldType::decode(0xff));
}

TEST_CASE("schema decoding follows Java's rules") {
  SUBCASE("names skip empty tokens") {
    auto s = Schema::decode(2, kLong, std::as_bytes(std::span(std::string_view("\x04\x02"))), ";Key;;Name;Size;");
    REQUIRE(s);
    CHECK(s->key_name == "Key");
    REQUIRE(s->columns.size() == 2);
    CHECK(s->columns[0].name == "Name");
    CHECK(s->columns[1].type.kind == FieldKind::Int);
    CHECK(s->variable_length);
    CHECK(s->version == 2);
  }
  SUBCASE("fixed-length records") {
    const std::string t = types({kInt, kLong, kBool});
    auto s = Schema::decode(0, kLong, std::as_bytes(std::span(t)), "K;A;B;C");
    REQUIRE(s);
    CHECK_FALSE(s->variable_length);
    CHECK(s->fixed_length == 13);
  }
  SUBCASE("sparse column extension") {
    const std::string t = types({kString, kInt, kLong, 0xff, 1, 1, 2});
    auto s = Schema::decode(0, kLong, std::as_bytes(std::span(t)), "K;A;B;C");
    REQUIRE(s);
    CHECK(s->has_sparse);
    CHECK_FALSE(s->columns[0].sparse);
    CHECK(s->columns[1].sparse);
    CHECK(s->columns[2].sparse);
  }
  SUBCASE("errors") {
    const std::string bad_ext = types({kInt, 0xff, 2});
    CHECK_FALSE(Schema::decode(0, kLong, std::as_bytes(std::span(bad_ext)), "K;A"));
    const std::string sparse_range = types({kInt, 0xff, 1, 5});
    CHECK_FALSE(Schema::decode(0, kLong, std::as_bytes(std::span(sparse_range)), "K;A"));
    const std::string dup = types({kInt, kInt, 0xff, 1, 0, 0});
    CHECK_FALSE(Schema::decode(0, kLong, std::as_bytes(std::span(dup)), "K;A;B"));
    // A second extension needs a separator, which is itself read as an extension type.
    const std::string two = types({kInt, kInt, 0xff, 1, 0, 0xff, 1, 1});
    CHECK_FALSE(Schema::decode(0, kLong, std::as_bytes(std::span(two)), "K;A;B"));
    const std::string one = types({kInt});
    CHECK_FALSE(Schema::decode(0, kLong, std::as_bytes(std::span(one)), "K;A;B"));  // names != columns
    CHECK_FALSE(Schema::decode(0, kLong, std::as_bytes(std::span(one)), ""));       // no key name
  }
}

TEST_CASE("buffer file header, parameters and free list") {
  FileBuilder fb = with_master({});
  fb.param("version", 7);
  fb.param("other", -3);
  fb.set(2, "x");
  fb.set_free(3, 5);
  fb.set(4, "y");
  fb.set_free(5, -1);
  fb.first_free(3);
  auto b = write(fb);
  auto f = BufferFile::open(b->path);
  REQUIRE_MESSAGE(f, (f ? "" : f.error().message));
  CHECK((*f)->buffer_size() == FileBuilder::kBufferSize);
  CHECK((*f)->buffer_count() == 6);
  CHECK((*f)->parameters().at("version") == 7);
  CHECK((*f)->parameters().at("other") == -3);
  CHECK((*f)->free_buffers() == std::vector<int>{3, 5});
  CHECK(*(*f)->is_empty(3));
  CHECK_FALSE((*f)->buffer(3));
  CHECK_FALSE((*f)->buffer(6));
  CHECK((*f)->buffer(2).has_value());

  SUBCASE("hostile headers") {
    TempDir dir;
    dir.write("bad-magic", fb.build(0x1122334455667788ULL));
    CHECK_FALSE(BufferFile::open(dir.path() / "bad-magic"));
    dir.write("bad-block", fb.build(0x2f30312c34292c2aULL, 100));
    CHECK_FALSE(BufferFile::open(dir.path() / "bad-block"));
    std::string ragged = fb.build();
    ragged.pop_back();
    dir.write("ragged", ragged);
    CHECK_FALSE(BufferFile::open(dir.path() / "ragged"));
    dir.write("short", "abc");
    CHECK_FALSE(BufferFile::open(dir.path() / "short"));
    FileBuilder loop = with_master({});
    loop.set_free(2, 3);
    loop.set_free(3, 2);
    loop.first_free(2);
    dir.write("loop", loop.build());
    CHECK_FALSE(BufferFile::open(dir.path() / "loop"));
    FileBuilder in_use = with_master({});
    in_use.set(2, "z");
    in_use.first_free(2);
    dir.write("in-use", in_use.build());
    CHECK_FALSE(BufferFile::open(dir.path() / "in-use"));
  }
}

TEST_CASE("long-key tables: variable records, sparse columns, interior nodes") {
  // T: key long; Name string, Size int, Note string (sparse), Flag byte (sparse).
  const std::string t = types({kString, kInt, kString, kByte, 0xff, 1, 2, 3});
  FileBuilder fb = with_master({test::table_record("T", 3, 2, kLong, t, "Key;Name;Size;Note;Flag", -1, 30, 3)});
  fb.set(2, test::interior(0, {{test::long_key(0), 3}, {test::long_key(20), 4}}));
  auto rec = [](std::string name, int size, std::vector<std::pair<int, std::string>> sparse) {
    Be b;
    b.str(name).i32(size).u8(static_cast<int>(sparse.size()));
    for (auto& [c, v] : sparse) b.u8(c).raw(v);
    return b.s;
  };
  fb.set(3, test::var_rec_leaf(1, {{test::long_key(1), rec("one", 1, {})},
                                   {test::long_key(10), rec("ten", 10, {{2, Be().str("note").s}})}},
                               -1, 4));
  fb.set(4, test::var_rec_leaf(1, {{test::long_key(30), rec("thirty", 30, {{3, Be().u8(0xfe).s}, {2, Be().null_str().s}})}}, 3, -1));
  auto b = write(fb);
  auto db = Database::open(b->path);
  REQUIRE_MESSAGE(db, (db ? "" : db.error().message));
  CHECK((*db)->database_id() == 0x0102030405060708LL);
  REQUIRE((*db)->tables().size() == 1);
  const TableInfo* table = (*db)->find_table("T");
  REQUIRE(table);
  CHECK(table->schema.version == 3);
  CHECK(table->max_key == 30);
  auto records = scan_all(**db, *table);
  REQUIRE(records.size() == 3);
  CHECK(records[0].key.integer == 1);
  CHECK(records[0].values[0].bytes == "one");
  CHECK(records[0].values[2].null);
  CHECK(records[0].values[3].null);
  CHECK(records[1].values[2].bytes == "note");
  CHECK(records[1].values[3].null);
  CHECK(records[2].key.integer == 30);
  CHECK(records[2].values[1].integer == 30);
  CHECK(records[2].values[2].null);              // stored as a null string
  CHECK(records[2].values[3].integer == -2);     // bytes are signed

  SUBCASE("a visitor can stop early") {
    int seen = 0;
    auto r = (*db)->scan(*table, [&](const Record&) { return ++seen < 2; });
    CHECK(r);
    CHECK(seen == 2);
  }
  SUBCASE("dump") {
    TempDir dir;
    const auto out = dir.path() / "dump.jsonl";
    std::FILE* f = std::fopen(out.c_str(), "wb");
    CHECK(dump_jsonl(**db, f, DumpOptions{}) == 0);
    std::fclose(f);
    std::ifstream in(out);
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK(text.find(R"({"t":"rec","table":0,"key":30,"v":["thirty",30,null,-2]})") != std::string::npos);
    CHECK(text.find(R"("field_types":"04020400ff010203")") != std::string::npos);
    CHECK(text.find(R"({"name":"Note","type":"string","sparse":true})") != std::string::npos);
  }
}

TEST_CASE("fixed-length records and every fixed field type") {
  const std::string t = types({kByte, kShort, kInt, kLong, kBool, kFixed10});
  FileBuilder fb = with_master({test::table_record("F", 0, 2, kLong, t, "K;B;S;I;L;Z;X", -1, 7, 2)});
  auto row = [](int v) {
    Be b;
    b.u8(v).i16(-v).i32(v * 1000).i64(-static_cast<std::int64_t>(v) << 40).u8(v == 1 ? 1 : 7).raw("0123456789");
    return b.s;
  };
  fb.set(2, test::fixed_rec_leaf(2, {{test::long_key(-5), row(1)}, {test::long_key(7), row(2)}}));
  auto b = write(fb);
  auto db = Database::open(b->path);
  REQUIRE(db);
  auto records = scan_all(**db, (*db)->tables()[0]);
  REQUIRE(records.size() == 2);
  CHECK(records[0].key.integer == -5);
  CHECK(records[1].values[0].integer == 2);
  CHECK(records[1].values[1].integer == -2);
  CHECK(records[1].values[2].integer == 2000);
  CHECK(records[1].values[3].integer == -(std::int64_t{2} << 40));
  CHECK(records[1].values[4].integer == 7);  // a boolean's raw byte
  CHECK(records[1].values[5].bytes == "0123456789");
}

TEST_CASE("variable keys: string-keyed tables and string index tables") {
  const std::string t = types({kInt});
  FileBuilder fb = with_master({test::table_record("Names", 0, 2, kString, t, "Name;Id", -1, 0, 2),
                                test::table_record("Names", 0, 4, 0x34, "", "IndexKey", 0, 0, 2)});
  Be vi;  // VarKey interior over one leaf
  vi.u8(3).u8(kString).i32(1).i32(0).i32(3);  // key offset 0 is unused by the walk
  fb.set(2, vi.s);
  fb.set(3, test::var_key_leaf(kString, {{Be().str("alpha").s, Be().i32(1).s}, {Be().str("beta").s, Be().i32(2).s}}));
  fb.set(4, test::var_key_leaf(0x34, {{Be().str("alpha").i64(100).s, ""}, {Be().str("beta").i64(200).s, ""}}));
  auto b = write(fb);
  auto db = Database::open(b->path);
  REQUIRE_MESSAGE(db, (db ? "" : db.error().message));
  REQUIRE((*db)->tables().size() == 2);
  auto names = scan_all(**db, (*db)->tables()[0]);
  REQUIRE(names.size() == 2);
  CHECK(names[1].key.bytes == "beta");
  CHECK(names[1].values[0].integer == 2);
  const TableInfo& index = (*db)->tables()[1];
  CHECK(index.is_index());
  CHECK((*db)->find_table("Names") == &(*db)->tables()[0]);
  auto keys = scan_all(**db, index);
  REQUIRE(keys.size() == 2);
  CHECK(keys[0].key.kind == FieldKind::Index);
  CHECK(keys[0].key.index[0].bytes == "alpha");
  CHECK(keys[0].key.index[1].integer == 100);
  CHECK(keys[0].values.empty());
}

TEST_CASE("fixed keys: interior, variable and fixed record leaves") {
  FileBuilder fb = with_master({test::table_record("Fx", 0, 2, kFixed10, types({kString}), "K;V", -1, 0, 2),
                                test::table_record("Idx", 0, 4, 0x33, "", "IndexKey", 1, 0, 1)});
  fb.set(2, test::interior(5, {{"AAAAAAAAAA", 3}}));
  fb.set(3, test::var_rec_leaf(6, {{"AAAAAAAAAA", Be().str("first").s}, {"BBBBBBBBBB", Be().str("second").s}}));
  fb.set(4, test::fixed_rec_leaf(7, {{Be().i64(9).i64(42).s, ""}}));
  auto b = write(fb);
  auto db = Database::open(b->path);
  REQUIRE_MESSAGE(db, (db ? "" : db.error().message));
  auto rows = scan_all(**db, (*db)->tables()[0]);
  REQUIRE(rows.size() == 2);
  CHECK(rows[1].key.bytes == "BBBBBBBBBB");
  CHECK(rows[1].values[0].bytes == "second");
  auto idx = scan_all(**db, (*db)->tables()[1]);
  REQUIRE(idx.size() == 1);
  CHECK(idx[0].key.index[0].integer == 9);
  CHECK(idx[0].key.index[1].integer == 42);
}

TEST_CASE("chained buffers: indirect records, indexed chains and the XOR mask") {
  const std::string t = types({kBinary});
  FileBuilder fb = with_master({test::table_record("Big", 0, 2, kLong, t, "K;Data", -1, 2, 2)});
  // Record 1 in a single chained buffer (type 9), record 2 in an indexed, masked one.
  const std::string small = Be().str("hello").s;
  std::string large_payload(2500, '\0');
  for (std::size_t i = 0; i < large_payload.size(); ++i) large_payload[i] = static_cast<char>(i * 7);
  const std::string large = Be().str(large_payload).s;
  fb.set(2, test::var_rec_leaf(1, {{test::long_key(1), Be().i32(3).s, true}, {test::long_key(2), Be().i32(4).s, true}}));
  fb.set(3, Be().u8(9).i32(static_cast<std::int64_t>(small.size())).raw(small).s);
  // Indexed: data space per node is buffer size - 1; ids in the head after next-index.
  const std::size_t space = FileBuilder::kBufferSize - 1;
  const std::size_t chunks = (large.size() + space - 1) / space;
  REQUIRE(chunks == 3);
  Be head;
  head.u8(8).i32(static_cast<std::int64_t>(large.size()) | std::int64_t{INT32_MIN}).i32(-1);
  for (std::size_t c = 0; c < chunks; ++c) {
    head.i32(static_cast<std::int64_t>(5 + c));
    std::string data = large.substr(c * space, space);
    for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<char>(data[i] ^ static_cast<char>(mask::kXorMask[i % 128]));
    fb.set(static_cast<int>(5 + c), Be().u8(9).raw(data).s);
  }
  fb.set(4, head.s);
  auto b = write(fb);
  auto db = Database::open(b->path);
  REQUIRE(db);
  auto rows = scan_all(**db, (*db)->tables()[0]);
  REQUIRE(rows.size() == 2);
  CHECK(rows[0].values[0].bytes == "hello");
  CHECK(rows[1].values[0].bytes == large_payload);
  CHECK((*db)->chained_buffers() == std::vector<int>{3, 4});

  SUBCASE("random access, and a layered buffer over a shadow") {
    auto whole = ChainedBuffer::open(**db, 4);
    REQUIRE(whole);
    CHECK(whole->size() == large.size());
    for (std::uint64_t off : {std::uint64_t{0}, std::uint64_t{1}, space - 3, space, 2 * space + 5}) {
      std::vector<std::byte> part(std::min<std::uint64_t>(40, large.size() - off));
      REQUIRE(whole->read(off, part));
      CHECK(std::memcmp(part.data(), large.data() + off, part.size()) == 0);
    }
    std::vector<std::byte> past(10);
    CHECK_FALSE(whole->read(large.size() - 5, past));
  }

  ScanStats stats;
  REQUIRE((*db)->scan((*db)->tables()[0], [](const Record&) { return true; }, &stats));
  CHECK(stats.indirect_records == 2);
  CHECK(stats.chained_indexed == 1);
  CHECK(stats.chained_masked == 1);
}

TEST_CASE("hostile trees are refused, not followed") {
  const std::string t = types({kInt});
  auto table = [&](int root) { return test::table_record("T", 0, root, kLong, t, "K;V", -1, 0, 0); };

  SUBCASE("a cycle") {
    FileBuilder fb = with_master({table(2)});
    fb.set(2, test::interior(0, {{test::long_key(0), 2}}));
    auto b = write(fb);
    auto db = Database::open(b->path);
    REQUIRE(db);
    CHECK_FALSE((*db)->scan((*db)->tables()[0], [](const Record&) { return true; }));
  }
  SUBCASE("a child out of range") {
    FileBuilder fb = with_master({table(2)});
    fb.set(2, test::interior(0, {{test::long_key(0), 99}}));
    auto b = write(fb);
    auto db = Database::open(b->path);
    REQUIRE(db);
    CHECK_FALSE((*db)->scan((*db)->tables()[0], [](const Record&) { return true; }));
  }
  SUBCASE("a key count past the node") {
    FileBuilder fb = with_master({table(2)});
    fb.set(2, Be().u8(2).i32(100000).i32(-1).i32(-1).s);
    auto b = write(fb);
    auto db = Database::open(b->path);
    REQUIRE(db);
    CHECK_FALSE((*db)->scan((*db)->tables()[0], [](const Record&) { return true; }));
  }
  SUBCASE("a record offset inside the entry table") {
    FileBuilder fb = with_master({test::table_record("T", 0, 2, kLong, types({kString}), "K;V", -1, 0, 1)});
    fb.set(2, Be().u8(1).i32(1).i32(-1).i32(-1).i64(1).i32(4).u8(0).s);
    auto b = write(fb);
    auto db = Database::open(b->path);
    REQUIRE(db);
    CHECK_FALSE((*db)->scan((*db)->tables()[0], [](const Record&) { return true; }));
  }
  SUBCASE("a string longer than its record") {
    FileBuilder fb = with_master({test::table_record("T", 0, 2, kLong, types({kString}), "K;V", -1, 0, 1)});
    fb.set(2, test::var_rec_leaf(1, {{test::long_key(1), Be().i32(500).raw("abc").s}}));
    auto b = write(fb);
    auto db = Database::open(b->path);
    REQUIRE(db);
    CHECK_FALSE((*db)->scan((*db)->tables()[0], [](const Record&) { return true; }));
  }
  SUBCASE("a node type that does not suit the key") {
    FileBuilder fb = with_master({test::table_record("T", 0, 2, kString, types({kInt}), "K;V", -1, 0, 1)});
    fb.set(2, test::fixed_rec_leaf(2, {{test::long_key(1), Be().i32(1).s}}));
    auto b = write(fb);
    auto db = Database::open(b->path);
    REQUIRE(db);
    CHECK_FALSE((*db)->scan((*db)->tables()[0], [](const Record&) { return true; }));
  }
  SUBCASE("keys out of order") {
    FileBuilder fb = with_master({table(2)});
    fb.set(2, test::fixed_rec_leaf(2, {{test::long_key(5), Be().i32(1).s}, {test::long_key(5), Be().i32(2).s}}));
    auto b = write(fb);
    auto db = Database::open(b->path);
    REQUIRE(db);
    CHECK_FALSE((*db)->scan((*db)->tables()[0], [](const Record&) { return true; }));
  }
  SUBCASE("a master table with an unsupported schema") {
    FileBuilder fb = with_master({test::table_record("T", 0, -1, 0x88, "", "K", -1, 0, 0)});
    auto b = write(fb);
    CHECK_FALSE(Database::open(b->path));
  }
  SUBCASE("no DBParms") {
    FileBuilder fb;
    fb.set(0, Be().u8(1).s);
    auto b = write(fb);
    CHECK_FALSE(Database::open(b->path));
  }
}

TEST_CASE("item directories open their highest db.N.gbf") {
  TempDir dir;
  const auto item = dir.path() / "~00000000.db";
  std::filesystem::create_directories(item);
  FileBuilder old_version = with_master({});
  FileBuilder current = with_master({test::table_record("New", 0, -1, kLong, "", "K", -1, 0, 0)});
  dir.write("~00000000.db/db.2.gbf", old_version.build());
  dir.write("~00000000.db/db.10.gbf", current.build());
  dir.write("~00000000.db/ver.11.gbf", "not a buffer file");
  dir.write("~00000000.db/db.x.gbf", "not a version");
  CHECK(current_buffer_file(item)->filename() == "db.10.gbf");
  auto db = Database::open(item);
  REQUIRE_MESSAGE(db, (db ? "" : db.error().message));
  CHECK((*db)->find_table("New") != nullptr);
  CHECK_FALSE(current_buffer_file(dir.path()));
}

TEST_CASE("packed databases") {
  FileBuilder fb = with_master({test::table_record("Packed", 0, -1, kLong, "", "K", -1, 0, 0)});
  const std::string content = fb.build();
  TempDir dir;
  dir.write("a.gdt", test::packed(content));
  seed('\2', test::packed(content));
  auto header = read_packed_header(dir.path() / "a.gdt");
  REQUIRE(header);
  CHECK(header->item_name == "item");
  CHECK(header->content_type == "Archive");
  CHECK(header->length == static_cast<std::int64_t>(content.size()));
  UnpackOptions options;
  options.scratch_dir = dir.path() / "scratch";
  auto db = Database::open(dir.path() / "a.gdt");
  REQUIRE_MESSAGE(db, (db ? "" : db.error().message));
  CHECK((*db)->find_table("Packed") != nullptr);

  dir.write("bad-crc.gdt", test::packed(content, 1));
  CHECK_FALSE(unpack(dir.path() / "bad-crc.gdt", options));
  dir.write("short.gdt", test::packed(content, 0, static_cast<std::int64_t>(content.size()) + 1));
  CHECK_FALSE(unpack(dir.path() / "short.gdt", options));
  dir.write("long.gdt", test::packed(content, 0, static_cast<std::int64_t>(content.size()) - 1));
  CHECK_FALSE(unpack(dir.path() / "long.gdt", options));
  options.max_size = 100;
  CHECK_FALSE(unpack(dir.path() / "a.gdt", options));
  std::string truncated = test::packed(content);
  truncated.resize(truncated.size() / 2);
  dir.write("truncated.gdt", truncated);
  CHECK_FALSE(unpack(dir.path() / "truncated.gdt", UnpackOptions{}));
}

TEST_CASE("a buffer file packed as Ghidra packs a .gdt unpacks to the same bytes") {
  FileBuilder fb = with_master({test::table_record("Packed", 0, -1, kLong, "", "K", -1, 0, 0)});
  const std::string content = fb.build();
  TempDir dir;
  dir.write("db.gbf", content);
  // Written beside an archive already there, which it replaces whole.
  dir.write("out.gdt", "an older archive");
  REQUIRE(write_packed(dir.path() / "db.gbf", dir.path() / "out.gdt", {.item_name = "Archive", .content_type = "Archive"}));
  CHECK_FALSE(std::filesystem::exists(dir.path() / "out.gdt.geryon-tmp"));
  auto header = read_packed_header(dir.path() / "out.gdt");
  REQUIRE(header);
  CHECK(header->item_name == "Archive");
  CHECK(header->content_type == "Archive");
  CHECK(header->file_type == 0);
  CHECK(header->length == static_cast<std::int64_t>(content.size()));
  UnpackOptions options;
  options.scratch_dir = dir.path() / "scratch";
  auto file = unpack(dir.path() / "out.gdt", options);
  REQUIRE_MESSAGE(file, (file ? "" : file.error().message));
  auto db = Database::open(dir.path() / "out.gdt");
  REQUIRE_MESSAGE(db, (db ? "" : db.error().message));
  CHECK((*db)->find_table("Packed") != nullptr);
  // Ghidra's layout: one block of header fields, then a ZIP entry closed by a data descriptor
  // and no central directory.
  std::ifstream in(dir.path() / "out.gdt", std::ios::binary);
  const std::string bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  REQUIRE(bytes.size() > 64);
  CHECK(bytes.substr(0, 4) == std::string("\xac\xed\x00\x05", 4));
  CHECK(static_cast<unsigned char>(bytes[4]) == 0x77);
  CHECK(bytes.find("PK\x03\x04") == 6 + static_cast<unsigned char>(bytes[5]));
  CHECK(bytes.substr(bytes.size() - 16, 4) == "PK\x07\x08");
  CHECK(bytes.find("PK\x01\x02") == std::string::npos);
  CHECK_FALSE(write_packed(dir.path() / "missing.gbf", dir.path() / "x.gdt", {}));
  CHECK_FALSE(std::filesystem::exists(dir.path() / "x.gdt"));
}

TEST_CASE("UTF-8 validation matches Java's strict decoder") {
  CHECK(is_valid_utf8("plain"));
  CHECK(is_valid_utf8("\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80"));
  CHECK_FALSE(is_valid_utf8("\xc0\x80"));          // overlong
  CHECK_FALSE(is_valid_utf8("\xed\xa0\x80"));      // surrogate
  CHECK_FALSE(is_valid_utf8("\xf4\x90\x80\x80"));  // past U+10FFFF
  CHECK_FALSE(is_valid_utf8("\xe2\x82"));          // truncated
  CHECK_FALSE(is_valid_utf8("\xff"));
}

TEST_CASE("table layouts are checked against a profile") {
  using Level = LayoutFinding::Level;
  static constexpr compat::ColumnLayout kProgramCols[] = {{"Value", "StringField", false, false}};
  static constexpr compat::ColumnLayout kSymbolCols[] = {{"Name", "StringField", false, false}, {"Flags", "ByteField", true, false}};
  static constexpr compat::ColumnLayout kTreeCols[] = {{"Name", "StringField", false, false}};
  static constexpr compat::TableLayout kLayouts[] = {
      {"Fragment Table0", 0, "LongField", "Key", kTreeCols},
      {"Missing", 1, "LongField", "Key", {}},
      {"Program", 0, "StringField", "Key", kProgramCols},
      {"Symbols", 5, "LongField", "Key", kSymbolCols},
  };
  compat::Profile profile{};
  profile.ghidra_version = "12.2";
  profile.program_layouts = kLayouts;

  auto findings_for = [&](const std::vector<std::string>& tables) {
    auto b = write(with_master(tables));
    auto db = Database::open(b->path);
    REQUIRE_MESSAGE(db, (db ? "" : db.error().message));
    CHECK(database_kind(**db) == DatabaseKind::Program);
    return check_layouts(**db, profile, DatabaseKind::Program);
  };
  const std::string sym = types({kString, kByte, 0xff, 1, 1});
  auto findings = findings_for({
      test::table_record("Program", 0, -1, kString, types({kString}), "Key;Value", -1, 0, 0),
      test::table_record("Symbols", 5, -1, kLong, sym, "Key;Name;Flags", -1, 0, 0),
      test::table_record("Fragment Table3", 0, -1, kLong, types({kString}), "Key;Name", -1, 0, 0),
      test::table_record("Property Map - Lengths", 0, -1, kLong, types({kInt}), "Key;Value", -1, 0, 0),
  });
  REQUIRE(findings.size() == 2);
  CHECK(findings[0].level == Level::Note);
  CHECK(findings[0].table == "Property Map - Lengths");
  CHECK(findings[1].level == Level::Warning);
  CHECK(findings[1].table == "Missing");

  findings = findings_for({
      test::table_record("Program", 0, -1, kString, types({kString}), "Key;Value", -1, 0, 0),
      test::table_record("Symbols", 5, -1, kLong, types({kString, kByte}), "Key;Name;Flags", -1, 0, 0),  // not sparse
      test::table_record("Fragment Table0", 1, -1, kLong, types({kString}), "Key;Name", -1, 0, 0),         // newer
      test::table_record("Missing", 0, -1, kLong, "", "Key", -1, 0, 0),                                  // older
  });
  REQUIRE(findings.size() == 3);
  CHECK(findings[0].table == "Symbols");
  CHECK(findings[0].level == Level::Error);
  CHECK(findings[1].table == "Fragment Table0");
  CHECK(findings[1].level == Level::Error);
  CHECK(findings[2].table == "Missing");
  CHECK(findings[2].level == Level::Warning);

  CHECK(check_layouts(**Database::open(write(with_master({}))->path), profile, DatabaseKind::Other).empty());
}

TEST_CASE("layered chained buffers read unwritten parts from their shadow") {
  FileBuilder fb = with_master({});
  const std::size_t space = FileBuilder::kBufferSize - 1;
  std::string original(2 * space + 100, '\0');
  for (std::size_t i = 0; i < original.size(); ++i) original[i] = static_cast<char>('a' + i % 26);
  // Original: three data buffers. Layered: the same size, only its middle part written.
  Be orig;
  orig.u8(8).i32(static_cast<std::int64_t>(original.size())).i32(-1).i32(3).i32(4).i32(5);
  fb.set(2, orig.s);
  for (int c = 0; c < 3; ++c) fb.set(3 + c, Be().u8(9).raw(original.substr(static_cast<std::size_t>(c) * space, space)).s);
  Be layer;
  layer.u8(8).i32(static_cast<std::int64_t>(original.size())).i32(-1).i32(-1).i32(7).i32(-1);
  fb.set(6, layer.s);
  fb.set(7, Be().u8(9).raw(std::string(space, 'Z')).s);
  auto b = write(fb);
  auto db = Database::open(b->path);
  REQUIRE(db);
  auto shadow = ChainedBuffer::open(**db, 2);
  REQUIRE(shadow);
  auto layered = ChainedBuffer::open(**db, 6, &*shadow);
  REQUIRE(layered);
  std::vector<std::byte> all(original.size());
  REQUIRE(layered->read(0, all));
  std::string expected = original;
  expected.replace(space, space, std::string(space, 'Z'));
  CHECK(std::memcmp(all.data(), expected.data(), all.size()) == 0);
  auto alone = ChainedBuffer::open(**db, 6);  // no shadow: unwritten parts are zeros
  REQUIRE(alone);
  std::vector<std::byte> first(4);
  REQUIRE(alone->read(0, first));
  CHECK(first == std::vector<std::byte>(4, std::byte{0}));
}
