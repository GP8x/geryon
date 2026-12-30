#include <doctest/doctest.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <map>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "geryon/base/paths.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/database.hh"
#include "geryon/db/layout.hh"
#include "geryon/db/store.hh"
#include "geryon/db/writer.hh"

using namespace geryon;
using namespace geryon::db;

#define REQUIRE_OK(expression)                               \
  do {                                                       \
    const auto outcome = (expression);                       \
    if (!outcome) MESSAGE(outcome.error().message);          \
    REQUIRE(static_cast<bool>(outcome));                     \
  } while (false)

namespace {

constexpr int kSmallBlock = 512;  // small buffers make deep trees quickly

FieldType type(FieldKind k) {
  FieldType t;
  t.kind = k;
  t.code = static_cast<std::uint8_t>(k);
  return t;
}

Column column(std::string name, FieldKind k, bool sparse = false) { return Column{.name = std::move(name), .type = type(k), .sparse = sparse}; }

Value number(FieldKind k, std::int64_t v) {
  Value out;
  out.kind = k;
  out.integer = v;
  return out;
}

Value text(std::string s, bool null = false) {
  Value out;
  out.kind = FieldKind::String;
  out.bytes = std::move(s);
  out.null = null;
  return out;
}

Value blob(std::string s) {
  Value out;
  out.kind = FieldKind::Binary;
  out.bytes = std::move(s);
  return out;
}

Value absent(FieldKind k) {
  Value out;
  out.kind = k;
  out.null = true;
  return out;
}

std::unique_ptr<Writer> make_writer(int block = kSmallBlock) {
  StoreOptions options;
  auto w = Writer::create(block, options);
  REQUIRE(w);
  return std::move(*w);
}

bool same(const Value& a, const Value& b) {
  if (a.null != b.null) return false;
  if (a.null) return true;
  return a.integer == b.integer && a.bytes == b.bytes;
}

bool same(const Record& a, const Record& b) {
  if (!same(a.key, b.key) || a.values.size() != b.values.size()) return false;
  for (std::size_t i = 0; i < a.values.size(); ++i) {
    if (!same(a.values[i], b.values[i])) return false;
  }
  return true;
}

std::string random_text(std::mt19937_64& rng, std::size_t max) {
  std::string s(rng() % (max + 1), 'a');
  for (char& c : s) c = static_cast<char>('a' + rng() % 26);
  return s;
}

// What a table should hold, kept in a plain map and compared with a scan.
template <typename Key>
void expect_table(Writer& w, const std::string& table, const std::map<Key, Record>& model) {
  auto it = model.begin();
  bool equal = true;
  std::size_t seen = 0;
  auto r = w.scan(table, [&](const Record& rec) {
    if (it == model.end() || !same(it->second, rec)) {
      equal = false;
      return false;
    }
    ++it;
    ++seen;
    return true;
  });
  REQUIRE(r);
  CHECK(equal);
  CHECK(seen == model.size());
  CHECK(w.find_table(table)->record_count == static_cast<int>(model.size()));
}

template <typename Key, typename MakeKey, typename MakeRecord>
void exercise(Writer& w, const std::string& table, int operations, std::uint64_t seed, std::uint64_t key_space, MakeKey make_key, MakeRecord make_record) {
  std::mt19937_64 rng(seed);
  std::map<Key, Record> model;
  std::vector<std::map<Key, Record>> history;
  std::vector<std::map<Key, Record>> future;
  const auto start = [&]() { REQUIRE(w.begin()); };
  start();
  std::map<Key, Record> committed = model;
  for (int i = 0; i < operations; ++i) {
    const std::uint64_t k = rng() % key_space;
    const auto [model_key, value] = make_key(k);
    const int action = static_cast<int>(rng() % 100);
    if (action < 62) {
      Record r = make_record(rng, value);
      REQUIRE_OK(w.put(table, r));
      model[model_key] = std::move(r);
    } else if (action < 85) {
      auto removed = w.erase(table, value);
      REQUIRE(removed);
      CHECK(*removed == (model.erase(model_key) == 1));
    } else if (action < 95) {
      auto found = w.get(table, value);
      REQUIRE(found);
      const auto in_model = model.find(model_key);
      CHECK(found->has_value() == (in_model != model.end()));
      if (found->has_value() && in_model != model.end()) CHECK(same(**found, in_model->second));
    } else if (action < 97) {
      // A transaction ends here, one way or the other.
      if (rng() % 4 == 0) {
        w.abort();
        model = committed;
      } else {
        auto done = w.commit();
        REQUIRE(done);
        if (*done) {
          history.push_back(committed);
          future.clear();
          while (history.size() > 50) history.erase(history.begin());
        }
        committed = model;
        REQUIRE(w.check());
      }
      start();
    } else if (action < 99) {
      auto done = w.commit();
      REQUIRE(done);
      if (*done) {
        history.push_back(committed);
        future.clear();
        while (history.size() > 50) history.erase(history.begin());
      }
      committed = model;
      if (!history.empty()) {
        auto undone = w.undo();
        REQUIRE(undone);
        CHECK(*undone);
        future.push_back(committed);
        committed = history.back();
        history.pop_back();
        model = committed;
        expect_table(w, table, model);
        if (rng() % 2 == 0) {
          auto redone = w.redo();
          REQUIRE(redone);
          CHECK(*redone);
          history.push_back(committed);
          committed = future.back();
          future.pop_back();
          model = committed;
        }
      }
      start();
    } else {
      expect_table(w, table, model);
    }
  }
  auto done = w.commit();
  REQUIRE(done);
  expect_table(w, table, model);
  auto consistent = w.check();
  if (!consistent) MESSAGE(consistent.error().message);
  CHECK(consistent);
}

}  // namespace

TEST_CASE("a writer's database shows what reading the master table shows") {
  auto writer = make_writer();
  Writer& w = *writer;
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns.push_back(column("Name", FieldKind::String));
  s.columns.push_back(column("Size", FieldKind::Int));
  REQUIRE_OK(w.begin());
  REQUIRE_OK(w.create_table("Things", s, {1}));
  REQUIRE(w.commit("create"));
  int committed = 0;
  for (int round = 0; round < 3; ++round) {
    REQUIRE_OK(w.begin());
    for (std::int64_t key = 0; key < 400; ++key) {
      Record record;
      record.key = number(FieldKind::Long, key * (round + 1));
      record.values = {text("n"), number(FieldKind::Int, round)};
      REQUIRE_OK(w.put("Things", record));
    }
    // Until it's committed a view is of the last commit, and it isn't kept for later.
    auto during = w.database();
    REQUIRE(during);
    CHECK((*during)->find_table("Things")->record_count == committed);
    REQUIRE(w.commit("more"));
    auto fast = w.database();
    REQUIRE(fast);
    auto read = Database::open(w.shared_store());
    REQUIRE(read);
    REQUIRE((*fast)->tables().size() == (*read)->tables().size());
    committed = (*read)->find_table("Things")->record_count;
    for (std::size_t i = 0; i < (*read)->tables().size(); ++i) {
      const TableInfo& a = (*fast)->tables()[i];
      const TableInfo& b = (*read)->tables()[i];
      CHECK(a.number == b.number);
      CHECK(a.name == b.name);
      CHECK(a.root_buffer == b.root_buffer);
      CHECK(a.indexed_column == b.indexed_column);
      CHECK(a.max_key == b.max_key);
      CHECK(a.record_count == b.record_count);
      CHECK(a.key_type_code == b.key_type_code);
      CHECK(a.encoded_field_types == b.encoded_field_types);
      CHECK(a.packed_names == b.packed_names);
      CHECK(a.schema.columns.size() == b.schema.columns.size());
    }
  }
}

TEST_CASE("a snapshot doesn't see later commits") {
  auto store = Store::create(kSmallBlock);
  REQUIRE(store);
  Store& s = **store;
  REQUIRE(s.begin());
  auto first = s.allocate();
  REQUIRE(first);
  first->data[0] = std::byte{1};
  CHECK(s.commit());
  const Snapshot before = s.snapshot();
  REQUIRE(s.begin());
  auto edited = s.edit(first->index);
  REQUIRE(edited);
  (*edited)[0] = std::byte{2};
  auto second = s.allocate();
  REQUIRE(second);
  // Only the transaction sees it so far.
  CHECK((*s.read(first->index))[0] == std::byte{2});
  CHECK((*s.snapshot().buffer(first->index))[0] == std::byte{1});
  CHECK(s.commit());
  const Snapshot after = s.snapshot();
  CHECK((*before.buffer(first->index))[0] == std::byte{1});
  CHECK(before.buffer_count() == 1);
  CHECK((*after.buffer(first->index))[0] == std::byte{2});
  CHECK(after.buffer_count() == 2);
  CHECK(after.commit() > before.commit());
}

TEST_CASE("undo and redo make earlier commits current") {
  auto store = Store::create(kSmallBlock);
  REQUIRE(store);
  Store& s = **store;
  REQUIRE(s.begin());
  const int id = s.allocate()->index;
  CHECK(s.commit());
  for (int i = 1; i <= 3; ++i) {
    REQUIRE(s.begin());
    (*s.edit(id))[0] = static_cast<std::byte>(i);
    CHECK(s.commit());
  }
  CHECK(s.undo());
  CHECK((*s.read(id))[0] == std::byte{2});
  CHECK(s.undo());
  CHECK((*s.read(id))[0] == std::byte{1});
  CHECK(s.redo());
  CHECK((*s.read(id))[0] == std::byte{2});
  REQUIRE(s.begin());
  (*s.edit(id))[0] = std::byte{9};
  CHECK(s.commit());
  CHECK_FALSE(s.can_redo());  // a new commit ends the old future
}

TEST_CASE("a transaction that changes nothing adds no history") {
  auto store = Store::create(kSmallBlock);
  REQUIRE(store);
  REQUIRE((*store)->begin());
  CHECK_FALSE((*store)->commit());
  CHECK_FALSE((*store)->can_undo());
}

TEST_CASE("a freed buffer comes back, last freed first") {
  auto store = Store::create(kSmallBlock);
  REQUIRE(store);
  Store& s = **store;
  REQUIRE(s.begin());
  const int a = s.allocate()->index;
  const int b = s.allocate()->index;
  CHECK(s.commit());
  REQUIRE(s.begin());
  REQUIRE(s.release(a));
  REQUIRE(s.release(b));
  CHECK_FALSE(s.read(a));
  CHECK_FALSE(s.release(a));
  CHECK(s.allocate()->index == b);
  CHECK(s.allocate()->index == a);
  CHECK(s.buffer_count() == 2);
}

TEST_CASE("memory is reclaimed once history and readers let go") {
  StoreOptions options;
  options.max_undos = 2;
  auto store = Store::create(kSmallBlock, options);
  REQUIRE(store);
  Store& s = **store;
  REQUIRE(s.begin());
  const int id = s.allocate()->index;
  CHECK(s.commit());
  std::optional<Snapshot> held = s.snapshot();
  for (int i = 0; i < 200; ++i) {
    REQUIRE(s.begin());
    (*s.edit(id))[0] = static_cast<std::byte>(i);
    CHECK(s.commit());
  }
  CHECK(s.spilled_buffers() <= 5);  // the pinned one, two of history, current, and one retiring
  CHECK((*held->buffer(id))[0] == std::byte{0});
  held.reset();
  s.clear_history();
  s.reclaim();
  CHECK(s.spilled_buffers() == 1);
}

TEST_CASE("readers see whole commits while a writer runs") {
  auto store = Store::create(kSmallBlock);
  REQUIRE(store);
  Store& s = **store;
  constexpr int kBuffers = 40;
  std::vector<int> ids;
  REQUIRE(s.begin());
  for (int i = 0; i < kBuffers; ++i) ids.push_back(s.allocate()->index);
  CHECK(s.commit());
  std::atomic<bool> stop{false};
  std::atomic<int> torn{0};
  std::atomic<std::uint64_t> reads{0};
  std::vector<std::thread> readers;
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&] {
      while (!stop.load()) {
        const Snapshot view = s.snapshot();
        const auto expected = (*view.buffer(ids[0]))[0];
        for (int id : ids) {
          if ((*view.buffer(id))[0] != expected) torn.fetch_add(1);
        }
        reads.fetch_add(1);
      }
    });
  }
  for (int round = 1; round <= 3000; ++round) {
    REQUIRE(s.begin());
    for (int id : ids) (*s.edit(id))[0] = static_cast<std::byte>(round);
    CHECK(s.commit());
  }
  stop.store(true);
  for (std::thread& t : readers) t.join();
  CHECK(torn.load() == 0);
  CHECK(reads.load() > 0);
}

TEST_CASE("a long-keyed table of fixed records behaves like a map") {
  auto w = make_writer();
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns = {column("A", FieldKind::Int), column("B", FieldKind::Long), column("C", FieldKind::Byte), column("D", FieldKind::Boolean)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("Fixed", s));
  REQUIRE(w->commit());
  exercise<std::int64_t>(*w, "Fixed", 20000, 1, 3000,
      [](std::uint64_t k) {
        const auto key = static_cast<std::int64_t>(k) - 1500;
        return std::pair{key, number(FieldKind::Long, key)};
      },
      [](std::mt19937_64& rng, const Value& key) {
        Record r;
        r.key = key;
        r.values = {number(FieldKind::Int, static_cast<std::int32_t>(rng())), number(FieldKind::Long, static_cast<std::int64_t>(rng())),
                    number(FieldKind::Byte, static_cast<std::int8_t>(rng())), number(FieldKind::Boolean, static_cast<std::int8_t>(rng() % 2))};
        return r;
      });
}

TEST_CASE("a long-keyed table of variable records moves big ones to chained buffers") {
  auto w = make_writer();
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns = {column("Name", FieldKind::String), column("Data", FieldKind::Binary), column("Size", FieldKind::Int)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("Var", s));
  REQUIRE(w->commit());
  exercise<std::int64_t>(*w, "Var", 15000, 2, 2000,
      [](std::uint64_t k) { return std::pair{static_cast<std::int64_t>(k), number(FieldKind::Long, static_cast<std::int64_t>(k))}; },
      [](std::mt19937_64& rng, const Value& key) {
        Record r;
        r.key = key;
        // Mostly small, sometimes much bigger than a buffer, sometimes null.
        const std::size_t size = rng() % 20 == 0 ? rng() % 5000 : rng() % 60;
        r.values = {text(random_text(rng, 40), rng() % 10 == 0), blob(random_text(rng, size)), number(FieldKind::Int, static_cast<std::int32_t>(rng()))};
        if (r.values[0].null) r.values[0].bytes.clear();
        return r;
      });
}

TEST_CASE("sparse columns are left out when null") {
  auto w = make_writer();
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns = {column("A", FieldKind::Int), column("B", FieldKind::Long, true), column("C", FieldKind::String, true), column("D", FieldKind::Short)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("Sparse", s));
  REQUIRE(w->commit());
  exercise<std::int64_t>(*w, "Sparse", 8000, 3, 800,
      [](std::uint64_t k) { return std::pair{static_cast<std::int64_t>(k), number(FieldKind::Long, static_cast<std::int64_t>(k))}; },
      [](std::mt19937_64& rng, const Value& key) {
        Record r;
        r.key = key;
        r.values = {number(FieldKind::Int, static_cast<std::int32_t>(rng())), rng() % 2 ? number(FieldKind::Long, 7) : absent(FieldKind::Long),
                    rng() % 2 ? text(random_text(rng, 30)) : absent(FieldKind::String), number(FieldKind::Short, static_cast<std::int16_t>(rng()))};
        return r;
      });
}

TEST_CASE("a table keyed by strings uses variable-key nodes") {
  auto w = make_writer();
  Schema s;
  s.key_name = "Name";
  s.key = type(FieldKind::String);
  s.columns = {column("Value", FieldKind::Int), column("Note", FieldKind::String)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("Strings", s));
  REQUIRE(w->commit());
  exercise<std::string>(*w, "Strings", 15000, 4, 2500,
      [](std::uint64_t k) {
        std::mt19937_64 rng(k);
        std::string key = "k" + random_text(rng, 45);
        return std::pair{key, text(key)};
      },
      [](std::mt19937_64& rng, const Value& key) {
        Record r;
        r.key = key;
        const std::size_t size = rng() % 30 == 0 ? rng() % 3000 : rng() % 40;
        r.values = {number(FieldKind::Int, static_cast<std::int32_t>(rng())), text(random_text(rng, size))};
        return r;
      });
}

TEST_CASE("a table keyed by fixed-length values uses fixed-key nodes") {
  auto w = make_writer();
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Fixed10);
  s.columns = {column("Note", FieldKind::String)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("Tenbyte", s));
  REQUIRE(w->commit());
  const auto key_of = [](std::uint64_t k) {
    std::string b(10, '\0');
    b[0] = static_cast<char>(k >> 8 ? 0xf0 : 0x10);  // the high bit must sort as unsigned
    b[8] = static_cast<char>(k >> 8);
    b[9] = static_cast<char>(k);
    Value v;
    v.kind = FieldKind::Fixed10;
    v.bytes = b;
    return std::pair{b, v};
  };
  exercise<std::string>(*w, "Tenbyte", 10000, 5, 2000, key_of,
      [](std::mt19937_64& rng, const Value& key) {
        Record r;
        r.key = key;
        const std::size_t size = rng() % 30 == 0 ? rng() % 2000 : rng() % 40;
        r.values = {text(random_text(rng, size))};
        return r;
      });
}

TEST_CASE("indexes stay in step with their table") {
  auto w = make_writer(1024);  // room for the longest index key
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns = {column("Group", FieldKind::Int), column("Name", FieldKind::String), column("Maybe", FieldKind::Long, true)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("Indexed", s, {0, 1, 2}));
  REQUIRE(w->commit());
  CHECK(w->tables().size() == 4);
  exercise<std::int64_t>(*w, "Indexed", 10000, 6, 1500,
      [](std::uint64_t k) { return std::pair{static_cast<std::int64_t>(k), number(FieldKind::Long, static_cast<std::int64_t>(k))}; },
      [](std::mt19937_64& rng, const Value& key) {
        Record r;
        r.key = key;
        r.values = {number(FieldKind::Int, static_cast<std::int32_t>(rng() % 40)), text(random_text(rng, 90)),
                    rng() % 2 ? number(FieldKind::Long, static_cast<std::int64_t>(rng() % 100)) : absent(FieldKind::Long)};
        return r;
      });
}

TEST_CASE("tables come and go, and a range can be erased") {
  auto w = make_writer();
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns = {column("Value", FieldKind::Int)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("A", s, {0}));
  REQUIRE(w->create_table("B", s));
  CHECK_FALSE(w->create_table("A", s));
  for (std::int64_t k = 0; k < 500; ++k) {
    Record r;
    r.key = number(FieldKind::Long, k);
    r.values = {number(FieldKind::Int, k % 7)};
    REQUIRE(w->put("A", r));
    REQUIRE(w->put("B", r));
  }
  auto removed = w->erase_range("A", number(FieldKind::Long, 100), number(FieldKind::Long, 399));
  REQUIRE(removed);
  CHECK(*removed == 300);
  CHECK(w->find_table("A")->record_count == 200);
  CHECK(*w->next_key("A") == 500);
  REQUIRE(w->commit());
  REQUIRE(w->check());

  REQUIRE(w->begin());
  REQUIRE(w->rename_table("B", "C"));
  CHECK(w->find_table("B") == nullptr);
  REQUIRE(w->clear("A"));
  CHECK(*w->next_key("A") == 0);
  REQUIRE(w->commit());
  REQUIRE(w->check());
  auto db = w->database();
  REQUIRE(db);
  CHECK((*db)->find_table("C") != nullptr);
  CHECK((*db)->find_table("A")->record_count == 0);

  REQUIRE(w->begin());
  REQUIRE(w->delete_table("A"));
  REQUIRE(w->delete_table("C"));
  REQUIRE(w->commit());
  REQUIRE(w->check());
  CHECK(w->tables().empty());
  auto undone = w->undo();
  REQUIRE(undone);
  CHECK(w->find_table("C") != nullptr);
  REQUIRE(w->check());
}

TEST_CASE("chained buffers grow, shrink, split and join") {
  auto w = make_writer();
  std::mt19937_64 rng(7);
  for (bool masked : {false, true}) {
    REQUIRE(w->begin());
    auto id = w->create_chained(100, masked);
    REQUIRE(id);
    std::string model(100, '\0');
    const auto expect = [&] {
      std::string out(model.size(), '?');
      REQUIRE(w->read_chained(*id, 0, std::as_writable_bytes(std::span(out))));
      CHECK(out == model);
    };
    for (int round = 0; round < 300; ++round) {
      const int action = static_cast<int>(rng() % 5);
      if (action < 2) {
        const std::size_t length = 1 + rng() % std::min<std::size_t>(model.size(), 1500);
        const std::size_t at = rng() % (model.size() - length + 1);
        std::string part = random_text(rng, length);
        part.resize(length, 'z');
        REQUIRE_OK(w->write_chained(*id, static_cast<int>(at), std::as_bytes(std::span(part))));
        model.replace(at, length, part);
      } else if (action == 2) {
        const std::size_t size = 1 + rng() % 40000;
        REQUIRE_OK(w->resize_chained(*id, static_cast<int>(size), true));
        model.resize(size, '\0');
      } else if (action == 3 && model.size() > 2) {
        const std::size_t at = 1 + rng() % (model.size() - 1);
        auto tail = w->split_chained(*id, static_cast<int>(at));
        REQUIRE(tail);
        REQUIRE(w->join_chained(*id, *tail));
      } else {
        expect();
      }
    }
    expect();
    REQUIRE(w->commit());
    auto db = w->database();
    REQUIRE(db);
    auto reader = ChainedBuffer::open(**db, *id);
    REQUIRE(reader);
    CHECK(reader->size() == model.size());
    std::string read(model.size(), '?');
    REQUIRE(reader->read(0, std::as_writable_bytes(std::span(read))));
    CHECK(read == model);
    REQUIRE(w->begin());
    REQUIRE(w->delete_chained(*id));
    REQUIRE(w->commit());
  }
}

TEST_CASE("a Database doesn't change as the Writer goes on") {
  auto w = make_writer();
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns = {column("Value", FieldKind::Int)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", s));
  Record r;
  r.key = number(FieldKind::Long, 1);
  r.values = {number(FieldKind::Int, 10)};
  REQUIRE(w->put("T", r));
  REQUIRE(w->commit());
  auto before = w->database();
  REQUIRE(before);
  REQUIRE(w->begin());
  r.values[0].integer = 20;
  REQUIRE(w->put("T", r));
  REQUIRE(w->commit());
  auto after = w->database();
  REQUIRE(after);
  const auto value_in = [](const Database& d) {
    std::int64_t v = -1;
    REQUIRE(d.scan(*d.find_table("T"), [&](const Record& rec) {
      v = rec.values[0].integer;
      return true;
    }));
    return v;
  };
  CHECK(value_in(**before) == 10);
  CHECK(value_in(**after) == 20);
}

TEST_CASE("a failed transaction must be aborted") {
  auto w = make_writer();
  CHECK_FALSE(w->put("nothing", Record{}));
  REQUIRE(w->begin());
  CHECK_FALSE(w->put("nothing", Record{}));  // a mistake in the arguments spoils nothing
  CHECK(w->in_transaction());
  w->abort();
  CHECK_FALSE(w->in_transaction());
}

namespace {

struct SavedDatabase {
  std::filesystem::path root;
  std::filesystem::path item;
  std::filesystem::path backups;
  SavedDatabase() {
    root = paths::user_cache_dir() / "tmp" / ("db-write-test-" + std::to_string(std::random_device{}()));
    item = root / "item.db";
    backups = root / "backups";
    std::filesystem::create_directories(item);
  }
  ~SavedDatabase() {
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
  }
};

Schema simple_schema() {
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns = {column("Value", FieldKind::Int), column("Name", FieldKind::String)};
  return s;
}

Record simple_record(std::int64_t key, std::int64_t value) {
  Record r;
  r.key = number(FieldKind::Long, key);
  r.values = {number(FieldKind::Int, value), text("record " + std::to_string(key))};
  return r;
}

void fill(Writer& w, std::string_view table, std::int64_t from, std::int64_t to, std::int64_t value) {
  REQUIRE(w.begin());
  for (std::int64_t k = from; k < to; ++k) REQUIRE(w.put(table, simple_record(k, value)));
  REQUIRE(w.commit());
}

std::int64_t value_at(Writer& w, std::string_view table, std::int64_t key) {
  auto r = w.get(table, number(FieldKind::Long, key));
  REQUIRE(r);
  return r->has_value() ? (**r).values[0].integer : -1;
}

}  // namespace

TEST_CASE("a save makes the next version, and the last one goes to the backups") {
  SavedDatabase d;
  auto w = make_writer();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema()));
  REQUIRE(w->commit());
  fill(*w, "T", 0, 400, 1);
  const SaveOptions options{.backup_dir = d.backups, .backups_kept = 2};
  REQUIRE_OK(w->save(d.item, options));
  CHECK_FALSE(w->changed());
  CHECK(std::filesystem::exists(d.item / "db.1.gbf"));

  fill(*w, "T", 100, 200, 2);
  CHECK(w->changed());
  REQUIRE_OK(w->save(d.item, options));
  CHECK(std::filesystem::exists(d.item / "db.2.gbf"));
  CHECK_FALSE(std::filesystem::exists(d.item / "db.1.gbf"));
  CHECK(std::filesystem::exists(d.backups / "db.1.gbf"));

  fill(*w, "T", 200, 300, 3);
  REQUIRE_OK(w->save(d.item, options));
  fill(*w, "T", 300, 400, 4);
  REQUIRE_OK(w->save(d.item, options));
  CHECK_FALSE(std::filesystem::exists(d.backups / "db.1.gbf"));  // two are kept
  CHECK(std::filesystem::exists(d.backups / "db.2.gbf"));
  CHECK(std::filesystem::exists(d.backups / "db.3.gbf"));

  auto reopened = Writer::open(d.item);
  REQUIRE(reopened);
  REQUIRE_OK((*reopened)->check());
  CHECK(value_at(**reopened, "T", 50) == 1);
  CHECK(value_at(**reopened, "T", 150) == 2);
  CHECK(value_at(**reopened, "T", 250) == 3);
  CHECK(value_at(**reopened, "T", 350) == 4);
  CHECK((*reopened)->find_table("T")->record_count == 400);
}

TEST_CASE("undo carries on across a save") {
  SavedDatabase d;
  auto w = make_writer();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema()));
  REQUIRE(w->commit());
  fill(*w, "T", 0, 300, 1);
  REQUIRE_OK(w->save(d.item));
  fill(*w, "T", 0, 300, 2);
  REQUIRE_OK(w->save(d.item));
  CHECK_FALSE(w->changed());
  CHECK(w->can_undo());
  CHECK(*w->undo());
  CHECK(value_at(*w, "T", 10) == 1);  // from the file a save replaced
  CHECK(w->changed());
  CHECK(*w->redo());
  CHECK(value_at(*w, "T", 10) == 2);
  CHECK_FALSE(w->changed());
  // How far from what's saved: steps of undo, or of redo.
  CHECK(w->unsaved_steps() == 0);
  fill(*w, "T", 0, 1, 3);
  fill(*w, "T", 1, 2, 4);
  CHECK(w->unsaved_steps() == 2);
  CHECK(*w->undo());
  CHECK(w->unsaved_steps() == 1);
  CHECK(*w->undo());
  CHECK(w->unsaved_steps() == 0);
  CHECK(*w->undo());
  CHECK(w->unsaved_steps() == 1);  // before the save: redo goes back to it
  // A new step there leaves the saved version out of reach of either.
  fill(*w, "T", 2, 3, 5);
  CHECK(w->changed());
  CHECK(w->unsaved_steps() == std::nullopt);
  CHECK(*w->undo());
  CHECK(w->unsaved_steps() == std::nullopt);
  CHECK(*w->redo());
  CHECK(*w->undo());
  // Going on from before the save, and saving, is a new version like any other.
  fill(*w, "T", 5, 6, 7);
  REQUIRE_OK(w->save(d.item));
  auto reopened = Writer::open(d.item);
  REQUIRE(reopened);
  CHECK(value_at(**reopened, "T", 5) == 7);
  CHECK(value_at(**reopened, "T", 10) == 1);
  REQUIRE_OK((*reopened)->check());
}

TEST_CASE("freed buffers survive a save and a reopen") {
  SavedDatabase d;
  auto w = make_writer();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema()));
  REQUIRE(w->commit());
  fill(*w, "T", 0, 500, 1);
  REQUIRE(w->begin());
  REQUIRE(w->erase_range("T", number(FieldKind::Long, 100), number(FieldKind::Long, 400)));
  REQUIRE(w->commit());
  auto before = w->database();
  REQUIRE(before);
  const auto free_count = (*before)->file().free_buffers().size();
  CHECK(free_count > 10);
  REQUIRE_OK(w->save(d.item));
  auto db = Database::open(d.item);
  REQUIRE(db);
  CHECK((*db)->file().free_buffers().size() == free_count);
  CHECK((*db)->file().buffer_count() == (*before)->file().buffer_count());
  CHECK((*db)->find_table("T")->record_count == 199);
}

TEST_CASE("a recovery snapshot brings unsaved work back") {
  SavedDatabase d;
  auto w = make_writer();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema()));
  REQUIRE(w->commit());
  fill(*w, "T", 0, 300, 1);
  REQUIRE_OK(w->save(d.item));
  CHECK_FALSE(w->can_recover(d.item));
  fill(*w, "T", 100, 200, 2);
  REQUIRE(w->begin());
  REQUIRE(w->erase_range("T", number(FieldKind::Long, 250), number(FieldKind::Long, 299)));
  REQUIRE(w->commit());
  REQUIRE_OK(w->write_recovery(d.item));
  CHECK(std::filesystem::exists(d.item / "snapshotA.grf"));
  fill(*w, "T", 0, 1, 9);
  REQUIRE_OK(w->write_recovery(d.item));
  CHECK(std::filesystem::exists(d.item / "snapshotB.grf"));
  w.reset();  // the crash

  auto reopened = Writer::open(d.item);
  REQUIRE(reopened);
  Writer& r = **reopened;
  CHECK(value_at(r, "T", 150) == 1);  // the file still has what was saved
  CHECK(r.can_recover(d.item));
  auto recovered = r.recover(d.item);
  REQUIRE(recovered);
  CHECK(*recovered);
  CHECK(value_at(r, "T", 0) == 9);  // the newer snapshot
  CHECK(value_at(r, "T", 150) == 2);
  CHECK(value_at(r, "T", 275) == -1);
  CHECK(r.find_table("T")->record_count == 250);
  CHECK(r.changed());
  REQUIRE_OK(r.check());
  REQUIRE_OK(r.save(d.item));
  CHECK_FALSE(r.can_recover(d.item));
  CHECK_FALSE(std::filesystem::exists(d.item / "snapshotA.grf"));
}

TEST_CASE("recovery snapshots of one file aren't used for another") {
  SavedDatabase d;
  auto w = make_writer();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema()));
  REQUIRE(w->commit());
  fill(*w, "T", 0, 10, 1);
  REQUIRE_OK(w->save(d.item));
  fill(*w, "T", 0, 10, 2);
  REQUIRE_OK(w->write_recovery(d.item));
  std::error_code ec;
  std::filesystem::copy_file(d.item / "snapshotA.grf", d.root / "kept.grf", ec);
  REQUIRE_OK(w->save(d.item));
  std::filesystem::copy_file(d.root / "kept.grf", d.item / "snapshotA.grf", ec);
  CHECK_FALSE(w->can_recover(d.item));  // it was of the version before
}

namespace {

Schema metadata_schema() {
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::String);
  s.columns = {column("Value", FieldKind::String)};
  return s;
}

std::unique_ptr<Writer> versioned_program(int db_version) {
  auto w = make_writer();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("Program", metadata_schema()));
  Record r;
  r.key = text("DB Version");
  r.values = {text(std::to_string(db_version))};
  REQUIRE(w->put("Program", r));
  REQUIRE(w->commit());
  return w;
}

}  // namespace

TEST_CASE("only what this release writes is writable") {
  using Verdict = WriteGate::Verdict;
  const compat::Profile& profile = compat::newest_profile();
  auto current = versioned_program(profile.program_db_version);
  auto newer = versioned_program(profile.program_db_version + 1);
  auto older = versioned_program(profile.program_db_version - 1);
  const auto verdict = [&](Writer& w) { return write_gate(**w.database(), profile); };
  CHECK(verdict(*newer).verdict == Verdict::ReadOnly);
  CHECK(verdict(*newer).reason.find("newer") != std::string::npos);
  CHECK(verdict(*older).verdict == Verdict::NeedsUpgrade);
  // A current program must also have the release's tables, so check the version alone here.
  CHECK(verdict(*current).verdict != Verdict::ReadOnly);

  auto unknown = make_writer();
  REQUIRE(unknown->begin());
  REQUIRE(unknown->create_table("Something Else", metadata_schema()));
  REQUIRE(unknown->commit());
  CHECK(verdict(*unknown).verdict == Verdict::ReadOnly);
}

TEST_CASE("tables made from the profile are what the release expects") {
  const compat::Profile& profile = compat::newest_profile();
  auto w = make_writer(Writer::kDefaultBlockSize);
  REQUIRE(w->begin());
  for (const compat::TableLayout& layout : profile.program_layouts) {
    std::vector<int> indexed;
    auto schema = schema_of(layout, indexed);
    REQUIRE_OK(schema);
    REQUIRE_OK(w->create_table(layout.name, *schema, indexed));
  }
  Record version;
  version.key = text("DB Version");
  version.values = {text(std::to_string(profile.program_db_version))};
  REQUIRE_OK(w->put("Program", version));
  REQUIRE(w->commit());
  auto db = w->database();
  REQUIRE(db);
  for (const LayoutFinding& f : check_layouts(**db, profile, DatabaseKind::Program)) {
    if (f.level != LayoutFinding::Level::Note) MESSAGE((f.table + ": " + f.message));
    CHECK(f.level == LayoutFinding::Level::Note);
  }
  CHECK(write_gate(**db, profile).verdict == WriteGate::Verdict::Writable);
  // The stored schema reads back with its key's name, and indexes come with it.
  const TableInfo* functions = (*db)->find_table("Function Bytes");
  if (functions != nullptr) CHECK_FALSE(functions->schema.key_name.empty());
}

TEST_CASE("tables can be read and snapshotted while they're written") {
  SavedDatabase d;
  auto w = make_writer();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema(), {0}));
  for (std::int64_t k = 0; k < 300; ++k) REQUIRE(w->put("T", simple_record(k, 0)));
  REQUIRE(w->commit());
  REQUIRE_OK(w->save(d.item));
  auto store = w->shared_store();
  std::atomic<bool> stop{false};
  std::atomic<int> torn{0};
  std::atomic<int> failures{0};
  std::atomic<std::uint64_t> scans{0};
  std::vector<std::thread> readers;
  for (int t = 0; t < 3; ++t) {
    readers.emplace_back([&] {
      while (!stop.load()) {
        auto db = Database::open(store);
        if (!db) {
          failures.fetch_add(1);
          continue;
        }
        // Every commit gives every record the same value, so one view holds one value.
        std::int64_t seen = -1;
        std::int64_t count = 0;
        auto r = (*db)->scan(*(*db)->find_table("T"), [&](const Record& rec) {
          if (seen >= 0 && rec.values[0].integer != seen) torn.fetch_add(1);
          seen = rec.values[0].integer;
          ++count;
          return true;
        });
        if (!r || count != 300) failures.fetch_add(1);
        scans.fetch_add(1);
      }
    });
  }
  std::thread snapshots([&] {
    while (!stop.load()) {
      if (!store->write_recovery(store->snapshot(), d.item)) failures.fetch_add(1);
    }
  });
  for (std::int64_t round = 1; round <= 150; ++round) {
    fill(*w, "T", 0, 300, round);
    if (round % 40 == 0) REQUIRE_OK(w->undo());
  }
  stop.store(true);
  for (std::thread& t : readers) t.join();
  snapshots.join();
  CHECK(torn.load() == 0);
  CHECK(failures.load() == 0);
  CHECK(scans.load() > 0);
  REQUIRE_OK(w->check());
}

TEST_CASE("the writer reports what each commit, undo and redo changed") {
  auto w = make_writer();
  w->track_changes();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema(), {0}));
  REQUIRE(w->commit("make"));
  CHECK(w->changes().records.empty());
  fill(*w, "T", 0, 3, 1);
  CHECK(w->changes().records.size() == 3);
  CHECK(w->changes().records[0].table == "T");
  CHECK_FALSE(w->changes().records[0].before.has_value());
  CHECK(w->changes().records[0].after->values[0].integer == 1);

  REQUIRE(w->begin());
  REQUIRE(w->put("T", simple_record(1, 2)));
  REQUIRE(w->erase("T", number(FieldKind::Long, 2)));
  REQUIRE(w->commit("edit"));
  REQUIRE(w->changes().records.size() == 2);
  CHECK(w->changes().records[0].before->values[0].integer == 1);
  CHECK(w->changes().records[0].after->values[0].integer == 2);
  CHECK_FALSE(w->changes().records[1].after.has_value());
  CHECK(w->undo_names().front() == "edit");

  REQUIRE(*w->undo());
  // Backwards, so that going through them in order gets from the new state to the old.
  REQUIRE(w->changes().records.size() == 2);
  CHECK(w->changes().records[0].after->key.integer == 2);
  CHECK(w->changes().records[1].after->values[0].integer == 1);
  CHECK(w->redo_names().front() == "edit");
  REQUIRE(*w->redo());
  CHECK(w->changes().records.size() == 2);
  CHECK(w->redo_names().empty());

  REQUIRE(w->begin());
  REQUIRE(w->erase_range("T", number(FieldKind::Long, 0), number(FieldKind::Long, 1)));
  CHECK(w->commit("range").has_value());
  CHECK(w->changes().records.size() == 2);
  REQUIRE(w->begin());
  REQUIRE(w->put("T", simple_record(5, 1)));
  w->abort();
  REQUIRE(w->begin());
  REQUIRE(w->put("T", simple_record(6, 1)));
  CHECK(w->commit("after").has_value());
  CHECK(w->changes().records.size() == 1);  // nothing of what was aborted
}

TEST_CASE("a transaction that lists no changes reports everything, as do its undo and redo") {
  auto w = make_writer();
  w->track_changes();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema(), {0}));
  REQUIRE(w->commit("make"));
  REQUIRE(w->begin());
  w->list_no_changes();
  REQUIRE(w->put("T", simple_record(1, 2)));
  REQUIRE(w->put("T", simple_record(2, 3)));
  REQUIRE(w->erase("T", number(FieldKind::Long, 2)));
  REQUIRE(w->commit("bulk"));
  CHECK(w->changes().everything);
  CHECK(w->changes().records.empty());
  // The index still follows what was erased.
  auto keys = w->keys_where("T", 0, number(FieldKind::Int, 3));
  REQUIRE_OK(keys);
  CHECK(keys->empty());
  REQUIRE(*w->undo());
  CHECK(w->changes().everything);
  auto gone = w->get("T", number(FieldKind::Long, 1));
  REQUIRE_OK(gone);
  CHECK_FALSE(gone->has_value());
  REQUIRE(*w->redo());
  CHECK(w->changes().everything);
  // The next transaction lists its changes again, and so does one merged after an aborted one.
  REQUIRE(w->begin());
  REQUIRE(w->put("T", simple_record(3, 4)));
  REQUIRE(w->commit("next"));
  CHECK_FALSE(w->changes().everything);
  CHECK(w->changes().records.size() == 1);
  REQUIRE(w->begin());
  w->list_no_changes();
  w->abort();
  REQUIRE(w->begin());
  REQUIRE(w->put("T", simple_record(4, 5)));
  REQUIRE(w->commit("after"));
  CHECK_FALSE(w->changes().everything);
  CHECK(w->changes().records.size() == 1);
  REQUIRE(w->check());
}

TEST_CASE("a transaction may leave some tables' changes unlisted, and names those it changed") {
  auto w = make_writer();
  w->track_changes();
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", simple_schema(), {0}));
  REQUIRE(w->create_table("U", simple_schema()));
  REQUIRE(w->create_table("V", simple_schema()));
  REQUIRE(w->commit("make"));
  REQUIRE(w->begin());
  REQUIRE(w->put("T", simple_record(1, 2)));  // listed before it's asked, then taken back
  w->list_no_changes({"T", "V"});
  REQUIRE(w->put("T", simple_record(2, 3)));
  REQUIRE(w->erase("T", number(FieldKind::Long, 1)));
  REQUIRE(w->put("U", simple_record(7, 1)));
  REQUIRE(w->commit("some"));
  const auto& made = w->changes();
  CHECK_FALSE(made.everything);
  REQUIRE(made.records.size() == 1);  // U's alone
  CHECK(made.records[0].table == "U");
  CHECK(made.unlisted == std::vector<std::string>{"T"});  // V wasn't changed
  CHECK(made.unlisted_table("T"));
  CHECK_FALSE(made.unlisted_table("U"));
  auto keys = w->keys_where("T", 0, number(FieldKind::Int, 3));
  REQUIRE_OK(keys);
  CHECK(keys->size() == 1);
  REQUIRE(*w->undo());
  CHECK(w->changes().unlisted == std::vector<std::string>{"T"});
  CHECK(w->changes().records.size() == 1);
  REQUIRE(*w->redo());
  CHECK(w->changes().unlisted == std::vector<std::string>{"T"});
  // The next transaction lists every table again.
  REQUIRE(w->begin());
  REQUIRE(w->put("T", simple_record(3, 4)));
  REQUIRE(w->commit("next"));
  CHECK(w->changes().unlisted.empty());
  CHECK(w->changes().records.size() == 1);
  REQUIRE(w->check());
}

TEST_CASE("records are found through their indexes") {
  auto w = make_writer(1024);
  Schema s;
  s.key_name = "Key";
  s.key = type(FieldKind::Long);
  s.columns = {column("Group", FieldKind::Int), column("Name", FieldKind::String)};
  REQUIRE(w->begin());
  REQUIRE(w->create_table("T", s, {0, 1}));
  const std::string long_name(100, 'x');
  for (std::int64_t k = -5; k < 300; ++k) {
    Record r;
    r.key = number(FieldKind::Long, k);
    r.values = {number(FieldKind::Int, k % 3), text(k % 2 == 0 ? long_name + "a" : long_name + "b")};
    REQUIRE(w->put("T", r));
  }
  auto group = w->keys_where("T", 0, number(FieldKind::Int, 1));
  REQUIRE_OK(group);
  CHECK(group->size() == 100);
  CHECK(group->front().integer == 1);
  CHECK(group->back().integer == 298);
  // The index only holds the start of these, so the records decide.
  auto named = w->keys_where("T", 1, text(long_name + "a"));
  REQUIRE_OK(named);
  CHECK(named->size() == 152);
  auto nothing = w->keys_where("T", 0, number(FieldKind::Int, 99));
  REQUIRE_OK(nothing);
  CHECK(nothing->empty());
  // An index iterator started at a value: the first entry there or after, in the column's order
  // and then the key's (C++'s % keeps the sign, so the groups run from -2 to 2).
  auto from_one = w->index_at_or_after("T", 0, number(FieldKind::Int, 1));
  REQUIRE_OK(from_one);
  REQUIRE(from_one->has_value());
  CHECK((*from_one)->first.integer == 1);
  CHECK((*from_one)->second.integer == 1);
  auto lowest = w->index_at_or_after("T", 0, number(FieldKind::Int, -10));
  REQUIRE_OK(lowest);
  REQUIRE(lowest->has_value());
  CHECK((*lowest)->first.integer == -2);
  CHECK((*lowest)->second.integer == -5);
  auto past = w->index_at_or_after("T", 0, number(FieldKind::Int, 3));
  REQUIRE_OK(past);
  CHECK_FALSE(past->has_value());
  CHECK_FALSE(w->index_at_or_after("T", 1, text("x")).has_value());  // only fixed-length columns
  REQUIRE(w->commit());
}
