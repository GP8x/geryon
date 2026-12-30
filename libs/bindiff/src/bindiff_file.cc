#include "geryon/bindiff/bindiff_file.hh"

#include <QCoreApplication>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QString>
#include <QVariant>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <utility>

#include "geryon/base/version.hh"
#include "geryon/bindiff/binexport.hh"
#include "geryon/compare/graph_diff.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"

namespace geryon::bindiff {

namespace {

using compare::FunctionMatch;
using compare::Matcher;

/// What Qt's SQL module needs: a QCoreApplication, made for a run that has none (the CLI's).
class QtApp {
 public:
  QtApp() {
    if (QCoreApplication::instance() != nullptr) return;
    static int argc = 1;
    static char name[] = "geryon";
    static char* argv[] = {name, nullptr};
    made_ = std::make_unique<QCoreApplication>(argc, argv);
  }

 private:
  std::unique_ptr<QCoreApplication> made_;
};

/// A connection of its own, closed and removed when it goes.
class Connection {
 public:
  Connection(const std::filesystem::path& path, bool read_only) {
    static std::atomic<int> next{0};
    name_ = QString::fromStdString("geryon-bindiff-" + std::to_string(next++));
    QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), name_);
    db.setDatabaseName(QString::fromStdString(path.string()));
    if (read_only) db.setConnectOptions(QStringLiteral("QSQLITE_OPEN_READONLY"));
    if (!db.open()) error_ = db.lastError().text().toStdString();
  }
  ~Connection() {
    {
      QSqlDatabase db = QSqlDatabase::database(name_, false);
      db.close();
    }
    QSqlDatabase::removeDatabase(name_);
  }
  Connection(const Connection&) = delete;
  Connection& operator=(const Connection&) = delete;

  [[nodiscard]] const std::string& error() const { return error_; }
  [[nodiscard]] QSqlDatabase db() const { return QSqlDatabase::database(name_, false); }

 private:
  QString name_;
  std::string error_;
};

[[nodiscard]] Result<void> driver_here() {
  if (!QSqlDatabase::isDriverAvailable(QStringLiteral("QSQLITE"))) return fail(Errc::Unsupported, "Qt's SQLite driver (QSQLITE) isn't installed");
  return {};
}

/// The tables BinDiff's DatabaseWriter::PrepareDatabase makes, their columns in order.
const std::vector<std::pair<std::string, std::vector<std::string>>>& schema() {
  static const std::vector<std::pair<std::string, std::vector<std::string>>> tables = {
      {"basicblockalgorithm", {"id", "name"}},
      {"functionalgorithm", {"id", "name"}},
      {"file",
       {"id", "filename", "exefilename", "hash", "functions", "libfunctions", "calls", "basicblocks", "libbasicblocks", "edges", "libedges", "instructions",
        "libinstructions"}},
      {"metadata", {"version", "file1", "file2", "description", "created", "modified", "similarity", "confidence"}},
      {"function",
       {"id", "address1", "name1", "address2", "name2", "similarity", "confidence", "flags", "algorithm", "evaluate", "commentsported", "basicblocks", "edges",
        "instructions"}},
      {"basicblock", {"id", "functionid", "address1", "address2", "algorithm", "evaluate"}},
      {"instruction", {"basicblockid", "address1", "address2"}},
  };
  return tables;
}

constexpr const char* kCreate[] = {
    "CREATE TABLE basicblockalgorithm (id SMALLINT PRIMARY KEY,name TEXT)",
    "CREATE TABLE functionalgorithm (id SMALLINT PRIMARY KEY,name TEXT)",
    "CREATE TABLE file (id INT,filename TEXT,exefilename TEXT,hash CHARACTER(40),functions INT,libfunctions INT,calls INT,basicblocks INT,"
    "libbasicblocks INT,edges INT,libedges INT,instructions INT,libinstructions INT)",
    "CREATE TABLE metadata (version TEXT,file1 INT,file2 INT,description TEXT,created DATE,modified DATE,similarity DOUBLE PRECISION,"
    "confidence DOUBLE PRECISION,FOREIGN KEY(file1) REFERENCES file(id),FOREIGN KEY(file2) REFERENCES file(id))",
    "CREATE TABLE function (id INT,address1 BIGINT,name1 TEXT,address2 BIGINT,name2 TEXT,similarity DOUBLE PRECISION,confidence DOUBLE PRECISION,"
    "flags INTEGER,algorithm SMALLINT,evaluate BOOLEAN,commentsported BOOLEAN,basicblocks INTEGER,edges INTEGER,instructions INTEGER,"
    "UNIQUE(address1, address2),PRIMARY KEY(id),FOREIGN KEY(algorithm) REFERENCES functionalgorithm(id))",
    "CREATE TABLE basicblock (id INT,functionid INT,address1 BIGINT,address2 BIGINT,algorithm SMALLINT,evaluate BOOLEAN,PRIMARY KEY(id),"
    "FOREIGN KEY(functionid) REFERENCES function(id),FOREIGN KEY(algorithm) REFERENCES basicblockalgorithm(id))",
    "CREATE TABLE instruction (basicblockid INT,address1 BIGINT,address2 BIGINT,FOREIGN KEY(basicblockid) REFERENCES basicblock(id))",
};

/// Geryon's matchers as rows of functionalgorithm, by Matcher's order, from 1; the tables name
/// their own algorithms, so these are Geryon's, not BinDiff's matching steps.
constexpr const char* kFunctionAlgorithms[] = {"function: exact bytes",     "function: exact instructions", "function: name matching",
                                               "function: string and import references", "function: call matching", "function: structure",
                                               "function: manual",          "function: imported"};
constexpr const char* kBlockAlgorithms[] = {"basicBlock: instruction correlation", "basicBlock: structure"};

[[nodiscard]] std::string now_utc() {
  const std::time_t t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  std::tm tm{};
  gmtime_r(&t, &tm);
  char text[32];
  std::strftime(text, sizeof text, "%Y-%m-%d %H:%M:%S", &tm);
  return text;
}

[[nodiscard]] Error sql_error(const QSqlQuery& q, std::string_view what) {
  return Error{Errc::Io, std::string(what) + ": " + q.lastError().text().toStdString()};
}

/// A program's `file` row as BinDiff counts its BinExport file: functions with a flow graph,
/// library ones apart.
struct Counted {
  BinDiffFile::Program row;
  std::map<std::uint64_t, BinExportFunction> functions;
};
[[nodiscard]] Result<Counted> counted(listing::ListingModel& m, const std::string& filename) {
  auto bytes = binexport(m);
  if (!bytes) return std::unexpected(bytes.error());
  auto file = read_binexport(*bytes);
  if (!file) return std::unexpected(file.error());
  Counted out;
  out.row.filename = filename.empty() ? m.program().name() : filename;
  out.row.exe_filename = file->executable_name;
  out.row.hash = file->executable_id;
  out.row.calls = file->call_edges;
  for (const BinExportFunction& f : file->functions) {
    out.functions[f.address] = f;
    if (f.blocks == 0) continue;
    const bool library = f.type == "LIBRARY";
    (library ? out.row.library_functions : out.row.functions) += 1;
    (library ? out.row.library_basic_blocks : out.row.basic_blocks) += f.blocks;
    (library ? out.row.library_edges : out.row.edges) += f.edges;
    (library ? out.row.library_instructions : out.row.instructions) += f.instructions;
  }
  return out;
}

[[nodiscard]] std::string shown_name(const std::map<std::uint64_t, BinExportFunction>& functions, std::uint64_t at) {
  const auto it = functions.find(at);
  if (it == functions.end()) return {};
  return it->second.demangled.empty() ? it->second.name : it->second.demangled;
}

}  // namespace

bool is_sqlite(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  char head[16] = {};
  in.read(head, sizeof head);
  return in.gcount() == 16 && std::string_view(head, 16) == std::string_view("SQLite format 3\0", 16);
}

Result<void> write_bindiff(const std::filesystem::path& out, listing::ListingModel& a, listing::ListingModel& b, const std::vector<FunctionMatch>& pairs,
                           const BinDiffWriteOptions& options, const std::function<bool()>& stop) {
  const QtApp app;
  if (auto r = driver_here(); !r) return r;
  auto ca = counted(a, options.filename1);
  if (!ca) return std::unexpected(ca.error());
  auto cb = counted(b, options.filename2);
  if (!cb) return std::unexpected(cb.error());
  std::error_code ec;
  std::filesystem::remove(out, ec);
  const Connection connection(out, false);
  if (!connection.error().empty()) return fail(Errc::Io, "can't write " + out.string() + ": " + connection.error());
  QSqlDatabase db = connection.db();
  {
    QSqlQuery q(db);
    for (const char* create : kCreate) {
      if (!q.exec(QString::fromLatin1(create))) return std::unexpected(sql_error(q, "the schema"));
    }
  }
  if (!db.transaction()) return fail(Errc::Io, "can't write " + out.string() + ": " + db.lastError().text().toStdString());
  QSqlQuery q(db);
  int id = 0;
  for (const char* name : kFunctionAlgorithms) {
    q.prepare(QStringLiteral("INSERT INTO functionalgorithm VALUES (?, ?)"));
    q.addBindValue(++id);
    q.addBindValue(QString::fromLatin1(name));
    if (!q.exec()) return std::unexpected(sql_error(q, "functionalgorithm"));
  }
  id = 0;
  for (const char* name : kBlockAlgorithms) {
    q.prepare(QStringLiteral("INSERT INTO basicblockalgorithm VALUES (?, ?)"));
    q.addBindValue(++id);
    q.addBindValue(QString::fromLatin1(name));
    if (!q.exec()) return std::unexpected(sql_error(q, "basicblockalgorithm"));
  }
  int file_id = 0;
  for (const Counted* c : {&*ca, &*cb}) {
    const BinDiffFile::Program& p = c->row;
    q.prepare(QStringLiteral("INSERT INTO file VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)"));
    for (const QVariant& v : {QVariant(++file_id), QVariant(QString::fromStdString(p.filename)), QVariant(QString::fromStdString(p.exe_filename)),
                              QVariant(QString::fromStdString(p.hash)), QVariant(p.functions), QVariant(p.library_functions), QVariant(p.calls),
                              QVariant(p.basic_blocks), QVariant(p.library_basic_blocks), QVariant(p.edges), QVariant(p.library_edges), QVariant(p.instructions),
                              QVariant(p.library_instructions)}) {
      q.addBindValue(v);
    }
    if (!q.exec()) return std::unexpected(sql_error(q, "file"));
  }
  // Each pair, its blocks matched as the CFG diff matches them and their instructions as the
  // correlation does.
  int function_id = 0, block_id = 0;
  long long matched_instructions = 0;
  double confidence = 0;
  for (const FunctionMatch& m : pairs) {
    if (stop && stop()) return fail(Errc::Canceled, "stopped");
    const program::Function* fa = a.function_at(m.a);
    const program::Function* fb = b.function_at(m.b);
    if (fa == nullptr || fb == nullptr) continue;
    struct BlockMatch {
      std::uint64_t a, b;
      bool structural;
      std::vector<std::pair<std::uint64_t, std::uint64_t>> instructions;
    };
    std::vector<BlockMatch> blocks;
    int edges = 0, instructions = 0;
    if (!fa->thunked && !fb->thunked && !fa->external && !fb->external) {
      auto d = compare::diff_graphs({&a, fa}, {&b, fb});
      if (d) {
        for (const compare::GraphDiff::Block& block : d->blocks) {
          if (block.a == graph::kNoVertex || block.b == graph::kNoVertex) continue;
          const analysis::CodeBlock& ba = d->a.blocks[block.a];
          const analysis::CodeBlock& bb = d->b.blocks[block.b];
          BlockMatch made{ba.first.offset, bb.first.offset, block.structural, {}};
          for (const auto& [x, y] : d->rows.correlation.a_to_b) {
            if (x >= ba.first && x <= ba.last && y >= bb.first && y <= bb.last) made.instructions.emplace_back(x.offset, y.offset);
          }
          instructions += static_cast<int>(made.instructions.size());
          blocks.push_back(std::move(made));
        }
        for (const compare::GraphDiff::Edge& e : d->edges) edges += e.a != graph::kNoEdge && e.b != graph::kNoEdge ? 1 : 0;
      }
    }
    q.prepare(QStringLiteral("INSERT INTO function VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)"));
    for (const QVariant& v : {QVariant(++function_id), QVariant(static_cast<qlonglong>(m.a.offset)), QVariant(QString::fromStdString(shown_name(ca->functions, m.a.offset))),
                              QVariant(static_cast<qlonglong>(m.b.offset)), QVariant(QString::fromStdString(shown_name(cb->functions, m.b.offset))),
                              QVariant(m.similarity), QVariant(m.confidence), QVariant(0), QVariant(static_cast<int>(m.by) + 1), QVariant(0), QVariant(0),
                              QVariant(static_cast<int>(blocks.size())), QVariant(edges), QVariant(instructions)}) {
      q.addBindValue(v);
    }
    if (!q.exec()) return std::unexpected(sql_error(q, "function"));
    for (const BlockMatch& block : blocks) {
      q.prepare(QStringLiteral("INSERT INTO basicblock VALUES (?,?,?,?,?,?)"));
      for (const QVariant& v : {QVariant(++block_id), QVariant(function_id), QVariant(static_cast<qlonglong>(block.a)), QVariant(static_cast<qlonglong>(block.b)),
                                QVariant(block.structural ? 2 : 1), QVariant(0)}) {
        q.addBindValue(v);
      }
      if (!q.exec()) return std::unexpected(sql_error(q, "basicblock"));
      for (const auto& [x, y] : block.instructions) {
        q.prepare(QStringLiteral("INSERT INTO instruction VALUES (?,?,?)"));
        q.addBindValue(block_id);
        q.addBindValue(static_cast<qlonglong>(x));
        q.addBindValue(static_cast<qlonglong>(y));
        if (!q.exec()) return std::unexpected(sql_error(q, "instruction"));
      }
    }
    matched_instructions += instructions;
    confidence += m.confidence;
  }
  // The whole match: matched instructions over both programs' (Geryon's measure, not BinDiff's
  // GetSimilarityScore), and the pairs' mean confidence.
  const long long total = static_cast<long long>(ca->row.instructions) + ca->row.library_instructions + cb->row.instructions + cb->row.library_instructions;
  const double similarity = total > 0 ? 2.0 * static_cast<double>(matched_instructions) / static_cast<double>(total) : 0.0;
  const std::string when = options.created.empty() ? now_utc() : options.created;
  q.prepare(QStringLiteral("INSERT INTO metadata VALUES (?,?,?,?,?,?,?,?)"));
  for (const QVariant& v : {QVariant(QString::fromStdString("Geryon " + std::string(geryon_version()))), QVariant(1), QVariant(2),
                            QVariant(QString::fromStdString(options.description)), QVariant(QString::fromStdString(when)), QVariant(QString::fromStdString(when)),
                            QVariant(similarity), QVariant(function_id > 0 ? confidence / function_id : 0.0)}) {
    q.addBindValue(v);
  }
  if (!q.exec()) return std::unexpected(sql_error(q, "metadata"));
  q.clear();
  if (!db.commit()) return fail(Errc::Io, "can't write " + out.string() + ": " + db.lastError().text().toStdString());
  return {};
}

Result<BinDiffFile> read_bindiff(const std::filesystem::path& path) {
  const QtApp app;
  if (auto r = driver_here(); !r) return std::unexpected(r.error());
  std::error_code ec;
  if (!std::filesystem::is_regular_file(path, ec)) return fail(Errc::NotFound, "no file " + path.string());
  if (!is_sqlite(path)) return fail(Errc::Parse, path.string() + " isn't an SQLite database");
  const Connection connection(path, true);
  if (!connection.error().empty()) return fail(Errc::Io, "can't read " + path.string() + ": " + connection.error());
  QSqlDatabase db = connection.db();
  BinDiffFile out;
  std::set<std::string> said;
  const auto problem = [&](std::string text) {
    if (said.insert(text).second) out.problems.push_back(std::move(text));
  };
  QSqlQuery q(db);
  // The tables and their columns.
  std::set<std::string> present;
  for (const auto& [table, columns] : schema()) {
    if (!q.exec(QString::fromStdString("PRAGMA table_info(" + table + ")"))) return std::unexpected(sql_error(q, "the schema"));
    std::vector<std::string> have;
    while (q.next()) have.push_back(q.value(1).toString().toStdString());
    if (have.empty()) {
      problem("no table " + table);
      continue;
    }
    present.insert(table);
    if (have != columns) problem("the table " + table + "'s columns aren't BinDiff's");
  }
  if (!present.contains("function") || !present.contains("file") || !present.contains("metadata")) return out;
  // Algorithms.
  std::map<int, std::string> function_algorithms, block_algorithms;
  for (const auto& [table, into] : {std::pair{"functionalgorithm", &function_algorithms}, std::pair{"basicblockalgorithm", &block_algorithms}}) {
    if (!present.contains(table) || !q.exec(QString::fromStdString(std::string("SELECT id, name FROM ") + table))) continue;
    while (q.next()) {
      if (!into->emplace(q.value(0).toInt(), q.value(1).toString().toStdString()).second) problem(std::string("two rows of ") + table + " have one id");
    }
  }
  // Files and the metadata.
  std::map<int, BinDiffFile::Program> files;
  if (q.exec(QStringLiteral("SELECT * FROM file"))) {
    while (q.next()) {
      BinDiffFile::Program p;
      p.filename = q.value(1).toString().toStdString();
      p.exe_filename = q.value(2).toString().toStdString();
      p.hash = q.value(3).toString().toStdString();
      int* counts[] = {&p.functions, &p.library_functions, &p.calls, &p.basic_blocks, &p.library_basic_blocks, &p.edges, &p.library_edges, &p.instructions,
                       &p.library_instructions};
      for (int i = 0; i < 9; ++i) *counts[i] = q.value(4 + i).toInt();
      if (!files.emplace(q.value(0).toInt(), p).second) problem("two file rows have one id");
    }
  }
  int metadata_rows = 0;
  if (q.exec(QStringLiteral("SELECT * FROM metadata"))) {
    while (q.next()) {
      ++metadata_rows;
      out.version = q.value(0).toString().toStdString();
      const int f1 = q.value(1).toInt(), f2 = q.value(2).toInt();
      out.description = q.value(3).toString().toStdString();
      out.created = q.value(4).toString().toStdString();
      out.modified = q.value(5).toString().toStdString();
      out.similarity = q.value(6).toDouble();
      out.confidence = q.value(7).toDouble();
      if (!files.contains(f1) || !files.contains(f2)) {
        problem("the metadata names a file row there isn't");
      } else {
        out.primary = files[f1];
        out.secondary = files[f2];
      }
    }
  }
  if (metadata_rows != 1) problem("the metadata has " + std::to_string(metadata_rows) + " rows, not one");
  // Function matches: each function once on each side.
  std::set<int> function_ids;
  std::set<std::uint64_t> seen1, seen2;
  if (q.exec(QStringLiteral("SELECT * FROM function ORDER BY address1"))) {
    while (q.next()) {
      BinDiffFile::Function f;
      const int fid = q.value(0).toInt();
      f.address1 = static_cast<std::uint64_t>(q.value(1).toLongLong());
      f.name1 = q.value(2).toString().toStdString();
      f.address2 = static_cast<std::uint64_t>(q.value(3).toLongLong());
      f.name2 = q.value(4).toString().toStdString();
      f.similarity = q.value(5).toDouble();
      f.confidence = q.value(6).toDouble();
      f.flags = q.value(7).toInt();
      const int algorithm = q.value(8).toInt();
      f.evaluate = q.value(9).toBool();
      f.comments_ported = q.value(10).toBool();
      f.basic_blocks = q.value(11).toInt();
      f.edges = q.value(12).toInt();
      f.instructions = q.value(13).toInt();
      if (const auto it = function_algorithms.find(algorithm); it != function_algorithms.end()) {
        f.algorithm = it->second;
      } else {
        problem("a function match's algorithm isn't in functionalgorithm");
      }
      if (!function_ids.insert(fid).second) problem("two function matches have one id");
      if (!seen1.insert(f.address1).second) problem("a primary function is matched more than once");
      if (!seen2.insert(f.address2).second) problem("a secondary function is matched more than once");
      if (f.similarity < 0 || f.similarity > 1 || f.confidence < 0 || f.confidence > 1) problem("a function match's similarity or confidence is outside 0 to 1");
      out.functions.push_back(std::move(f));
    }
  }
  // Basic block and instruction matches.
  std::map<int, int> block_function;
  std::map<int, int> blocks_of;  // function id: its blocks
  if (present.contains("basicblock") && q.exec(QStringLiteral("SELECT id, functionid, algorithm FROM basicblock"))) {
    while (q.next()) {
      ++out.basic_block_matches;
      const int bid = q.value(0).toInt(), fid = q.value(1).toInt();
      if (!block_function.emplace(bid, fid).second) problem("two basic block matches have one id");
      if (!function_ids.contains(fid)) problem("a basic block match's function match isn't there");
      if (!block_algorithms.contains(q.value(2).toInt())) problem("a basic block match's algorithm isn't in basicblockalgorithm");
      ++blocks_of[fid];
    }
  }
  if (present.contains("basicblock") &&
      q.exec(QStringLiteral("SELECT COUNT(*) FROM (SELECT functionid, address1 FROM basicblock GROUP BY functionid, address1 HAVING COUNT(*) > 1)")) && q.next() &&
      q.value(0).toInt() > 0) {
    problem("a basic block is matched more than once in a function match");
  }
  if (present.contains("instruction") && q.exec(QStringLiteral("SELECT basicblockid FROM instruction"))) {
    while (q.next()) {
      ++out.instruction_matches;
      if (!block_function.contains(q.value(0).toInt())) problem("an instruction match's basic block match isn't there");
    }
  }
  if (present.contains("instruction") &&
      q.exec(QStringLiteral("SELECT COUNT(*) FROM (SELECT basicblockid, address1 FROM instruction GROUP BY basicblockid, address1 HAVING COUNT(*) > 1)")) &&
      q.next() && q.value(0).toInt() > 0) {
    problem("an instruction is matched more than once in a basic block match");
  }
  if (q.exec(QStringLiteral("SELECT id, basicblocks FROM function"))) {
    while (q.next()) {
      if (blocks_of[q.value(0).toInt()] != q.value(1).toInt()) problem("a function match's basicblocks isn't how many basic block matches it has");
    }
  }
  q.clear();
  return out;
}

ImportedPairs imported_pairs(const BinDiffFile& file, const listing::ListingModel& a, const listing::ListingModel& b) {
  ImportedPairs out;
  const program::AddressSpace* sa = a.program().addresses().default_space();
  const program::AddressSpace* sb = b.program().addresses().default_space();
  for (const BinDiffFile::Function& f : file.functions) {
    const program::Address x{sa, f.address1}, y{sb, f.address2};
    if (sa == nullptr || sb == nullptr || a.function_at(x) == nullptr || b.function_at(y) == nullptr) {
      ++out.missing;
      continue;
    }
    FunctionMatch m;
    m.a = x;
    m.b = y;
    m.by = Matcher::Imported;
    m.similarity = f.similarity;
    m.confidence = f.confidence;
    out.pairs.push_back(m);
  }
  return out;
}

}  // namespace geryon::bindiff
