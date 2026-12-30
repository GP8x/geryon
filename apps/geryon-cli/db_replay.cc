#include <charconv>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "db_cmd.hh"
#include "geryon/base/paths.hh"
#include "geryon/db/writer.hh"

namespace geryon::cli {

namespace {

using db::FieldKind;

std::vector<std::string> split(const std::string& line) {
  std::vector<std::string> out;
  std::size_t at = 0;
  while (true) {
    const std::size_t space = line.find(' ', at);
    out.push_back(line.substr(at, space == std::string::npos ? space : space - at));
    if (space == std::string::npos) return out;
    at = space + 1;
  }
}

std::string from_hex(std::string_view hex) {
  std::string out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
    unsigned byte = 0;
    std::from_chars(hex.data() + i, hex.data() + i + 2, byte, 16);
    out.push_back(static_cast<char>(byte));
  }
  return out;
}

db::Value value_of(const db::FieldType& type, const std::string& token) {
  db::Value v;
  v.kind = type.kind;
  if (token == "n") {
    v.null = true;
  } else if (token[0] == 'i') {
    std::from_chars(token.data() + 1, token.data() + token.size(), v.integer);
  } else {
    v.bytes = from_hex(std::string_view(token).substr(1));
  }
  return v;
}

db::FieldType type_of(const std::string& code) {
  int n = 0;
  std::from_chars(code.data(), code.data() + code.size(), n);
  return *db::FieldType::decode(static_cast<std::uint8_t>(n));
}

std::vector<std::string> list_of(const std::string& token) {
  std::vector<std::string> out;
  if (token == "-") return out;
  std::size_t at = 0;
  while (true) {
    const std::size_t comma = token.find(',', at);
    out.push_back(token.substr(at, comma == std::string::npos ? comma : comma - at));
    if (comma == std::string::npos) return out;
    at = comma + 1;
  }
}

Result<void> create_table(db::Writer& w, const std::vector<std::string>& op) {
  db::Schema s;
  s.key_name = "K";
  s.key = type_of(op[2]);
  int c = 0;
  for (std::string column : list_of(op[3])) {
    const bool sparse = column.back() == 's';
    if (sparse) column.pop_back();
    s.columns.push_back(db::Column{.name = "c" + std::to_string(c++), .type = type_of(column), .sparse = sparse});
  }
  std::vector<int> indexed;
  for (const std::string& column : list_of(op[4])) indexed.push_back(std::stoi(column));
  return w.create_table(op[1], s, indexed);
}

Result<void> put(db::Writer& w, const std::vector<std::string>& op) {
  const db::TableInfo* t = w.find_table(op[1]);
  if (t == nullptr) return fail(Errc::NotFound, "no table " + op[1]);
  db::Record r;
  r.key = value_of(t->schema.key, op[2]);
  for (std::size_t c = 0; c < t->schema.columns.size(); ++c) r.values.push_back(value_of(t->schema.columns[c].type, op[3 + c]));
  return w.put(op[1], r);
}

class Replay {
 public:
  Replay(db::Writer& w, std::filesystem::path save_dir) : w_(w), save_dir_(std::move(save_dir)) {}

  Result<void> apply(const std::vector<std::string>& op) {
    const std::string& kind = op[0];
    if (kind == "T") return create_table(w_, op);
    if (kind == "B") return w_.begin();
    if (kind == "C") {
      auto r = w_.commit();
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind == "A") {
      w_.abort();
      return {};
    }
    if (kind == "U" || kind == "R") {
      auto r = kind == "U" ? w_.undo() : w_.redo();
      if (!r) return std::unexpected(r.error());
      if (!*r) return fail(Errc::InvalidArgument, "nothing to undo or redo");
      return {};
    }
    if (kind == "S") return w_.save(save_dir_);
    if (kind == "P") return put(w_, op);
    if (kind == "D") {
      auto r = w_.erase(op[1], key_of(op[1], op[2]));
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind == "G") {
      auto r = w_.erase_range(op[1], key_of(op[1], op[2]), key_of(op[1], op[3]));
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (kind == "E") return w_.clear(op[1]);
    if (kind == "X") return w_.delete_table(op[1]);
    if (kind == "M") return w_.rename_table(op[1], op[2]);
    if (kind == "H") {
      auto id = w_.create_chained(std::stoi(op[2]), op[3] == "1");
      if (!id) return std::unexpected(id.error());
      chained_[std::stoi(op[1])] = *id;
      return {};
    }
    if (kind == "W") {
      const std::string data = from_hex(op[3]);
      return w_.write_chained(chained_.at(std::stoi(op[1])), std::stoi(op[2]), std::as_bytes(std::span(data)));
    }
    if (kind == "Z") return w_.resize_chained(chained_.at(std::stoi(op[1])), std::stoi(op[2]), true);
    if (kind == "Y") return w_.delete_chained(chained_.at(std::stoi(op[1])));
    if (kind == "K") {
      auto id = w_.split_chained(chained_.at(std::stoi(op[1])), std::stoi(op[2]));
      if (!id) return std::unexpected(id.error());
      chained_[std::stoi(op[3])] = *id;
      return {};
    }
    if (kind == "J") return w_.join_chained(chained_.at(std::stoi(op[1])), chained_.at(std::stoi(op[2])));
    return fail(Errc::InvalidArgument, "unknown operation " + kind);
  }

 private:
  db::Value key_of(const std::string& table, const std::string& token) const {
    const db::TableInfo* t = w_.find_table(table);
    return t == nullptr ? db::Value{} : value_of(t->schema.key, token);
  }

  db::Writer& w_;
  std::filesystem::path save_dir_;
  std::map<int, int> chained_;
};

}  // namespace

int run_db_replay(const DbArgs& args) {
  db::StoreOptions options;
  auto writer = args.input.empty() ? db::Writer::create(args.block_size, options) : db::Writer::open(args.input, options);
  if (!writer) {
    std::fprintf(stderr, "%s\n", writer.error().message.c_str());
    return 1;
  }
  std::ifstream log(args.log);
  if (!log) {
    std::fprintf(stderr, "can't read %s\n", args.log.c_str());
    return 1;
  }
  const std::filesystem::path out(args.output);
  const std::filesystem::path save_dir = out.string() + ".saves";
  std::error_code ec;
  std::filesystem::remove_all(save_dir, ec);
  Replay replay(**writer, save_dir);
  if (!args.recover_dir.empty()) {
    auto recovered = (*writer)->recover(args.recover_dir);
    if (!recovered || !*recovered) {
      std::fprintf(stderr, "nothing recovered from %s\n", args.recover_dir.c_str());
      return 1;
    }
  }
  std::string line;
  long number = 0;
  while (std::getline(log, line)) {
    ++number;
    if (auto r = replay.apply(split(line)); !r) {
      std::fprintf(stderr, "line %ld: %s\n", number, r.error().message.c_str());
      return 1;
    }
  }
  if (auto r = (*writer)->check(); !r) {
    std::fprintf(stderr, "%s\n", r.error().message.c_str());
    return 1;
  }
  if (!args.recovery_dir.empty()) {
    if (auto r = (*writer)->write_recovery(args.recovery_dir); !r) {
      std::fprintf(stderr, "%s\n", r.error().message.c_str());
      return 1;
    }
  }
  if (auto r = (*writer)->save_copy(out); !r) {
    std::fprintf(stderr, "%s\n", r.error().message.c_str());
    return 1;
  }
  std::filesystem::remove_all(save_dir, ec);
  return 0;
}

}  // namespace geryon::cli
