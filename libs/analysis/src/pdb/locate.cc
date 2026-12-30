#include "pdb/locate.hh"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <memory>
#include <mutex>
#include <system_error>

#include "geryon/analysis/beside.hh"
#include "geryon/formats/pdb/pdb.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis::pdb {

namespace fs = std::filesystem;
using formats::pdb::PdbByteReader;

namespace {

bool is_file(const fs::path& p) {
  std::error_code ec;
  return fs::is_regular_file(p, ec);
}

bool is_dir(const fs::path& p) {
  std::error_code ec;
  return fs::is_directory(p, ec);
}

std::string lower(std::string s) {
  std::ranges::transform(s, s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return s;
}

bool equals_ignore_case(const std::string& a, const std::string& b) { return lower(a) == lower(b); }

/// Integer.parseInt(s, radix) and parseUnsignedInt: a sign (only '+' unsigned), digits, in range.
std::optional<std::int64_t> java_parse(const std::string& s, int radix, bool is_unsigned) {
  if (s.empty()) return std::nullopt;
  std::size_t i = 0;
  bool negative = false;
  if (s[0] == '+' || s[0] == '-') {
    if (s[0] == '-') {
      if (is_unsigned) return std::nullopt;
      negative = true;
    }
    i = 1;
    if (s.size() == 1) return std::nullopt;
  }
  std::uint64_t v = 0;
  for (; i < s.size(); ++i) {
    const int c = std::tolower(static_cast<unsigned char>(s[i]));
    int d = -1;
    if (c >= '0' && c <= '9') d = c - '0';
    if (c >= 'a' && c <= 'z') d = c - 'a' + 10;
    if (d < 0 || d >= radix) return std::nullopt;
    v = v * static_cast<std::uint64_t>(radix) + static_cast<std::uint64_t>(d);
    if (v > 0xffffffffULL) return std::nullopt;
  }
  if (is_unsigned) return static_cast<std::int64_t>(v);
  const std::int64_t r = negative ? -static_cast<std::int64_t>(v) : static_cast<std::int64_t>(v);
  if (r < INT32_MIN || r > INT32_MAX) return std::nullopt;
  return r;
}

/// FilenameUtils.getBaseName and getExtension, over the name after the last separator.
std::string base_name(const std::string& name) {
  const auto dot = name.rfind('.');
  return dot == std::string::npos ? name : name.substr(0, dot);
}
std::string extension(const std::string& name) {
  const auto dot = name.rfind('.');
  return dot == std::string::npos ? std::string() : name.substr(dot + 1);
}

/// AbstractSymbolServer.getCompressedFilename: the extension's last character made '_'.
std::string compressed_name(const std::string& name) {
  const std::string ext = extension(name);
  return base_name(name) + "." + (ext.empty() ? std::string() : ext.substr(0, ext.size() - 1)) + "_";
}


/// SymbolFileInfo.fromSubdirectoryPath: a signature or GUID, then the age, in hex.
std::optional<SymbolFileInfo> from_subdirectory(const std::string& path, const std::string& sub) {
  SymbolFileInfo info{path, {}};
  if (8 < sub.size() && sub.size() < 32) {
    const auto sig = java_parse(sub.substr(0, 8), 16, true);
    const auto age = java_parse(sub.substr(8), 16, true);
    if (!sig || !age) return std::nullopt;
    info.ids.signature = static_cast<std::int32_t>(*sig);
    info.ids.age = static_cast<std::int32_t>(*age);
    return info;
  }
  if (sub.size() > 32) {
    info.ids.guid = parse_guid(sub.substr(0, 32));
    const auto age = java_parse(sub.substr(32), 16, true);
    if (!info.ids.guid || !age) return std::nullopt;
    info.ids.age = static_cast<std::int32_t>(*age);
    return info;
  }
  return std::nullopt;
}

/// LocalSymbolStore.hasSymbolFileInfoMatch without ANY_ID or ANY_AGE.
bool matches(const SymbolFileInfo& wanted, const SymbolFileInfo& found) {
  return equals_ignore_case(wanted.unique_name(), found.unique_name()) && wanted.ids.age == found.ids.age;
}

/// A symbol server or store, as the registry makes one from its location string.
class Server {
 public:
  virtual ~Server() = default;
  [[nodiscard]] virtual bool trusted() const { return true; }
  [[nodiscard]] virtual bool store() const { return false; }  ///< a SymbolStore
  /// find with ONLY_FIRST_RESULT: the relative path of the first match.
  virtual std::optional<std::string> find(const SymbolFileInfo& info) = 0;
  [[nodiscard]] virtual fs::path file(const std::string& relative) const = 0;
  /// find without ONLY_FIRST_RESULT, ANY_AGE and ANY_ID as asked: each match's relative path and
  /// its identifiers as found.
  virtual std::vector<std::pair<std::string, PdbIdentifiers>> find_all(const SymbolFileInfo& info, bool any_age, bool any_id) {
    std::vector<std::pair<std::string, PdbIdentifiers>> out;
    (void)any_age;
    (void)any_id;
    if (auto r = find(info)) out.emplace_back(*r, info.ids);
    return out;
  }
  [[nodiscard]] virtual bool remote() const { return false; }
};

/// hasSymbolFileInfoMatch with the find options: the same id and age, the same id at any age, or any.
bool matches_with(const SymbolFileInfo& wanted, const PdbIdentifiers& found, bool any_age, bool any_id) {
  if (any_id) return true;
  const SymbolFileInfo f{wanted.path, found};
  if (!equals_ignore_case(wanted.unique_name(), f.unique_name())) return false;
  return any_age || wanted.ids.age == found.age;
}

/// searchLevel0 with the options: the named file, if its identifiers match as asked.
std::vector<std::pair<std::string, PdbIdentifiers>> search_level0_all(const fs::path& root, const SymbolFileInfo& info, bool any_age, bool any_id) {
  std::vector<std::pair<std::string, PdbIdentifiers>> out;
  const fs::path f = root / info.name();
  if (!is_file(f)) return out;
  const auto ids = pdb_identifiers(f);
  if (!ids || !matches_with(info, *ids, any_age, any_id)) return out;
  out.emplace_back(f.filename().string(), *ids);
  return out;
}

/// LocalSymbolStore.searchLevel0: the file named in the directory, if its identifiers match.
std::optional<std::string> search_level0(const fs::path& root, const SymbolFileInfo& info) {
  const fs::path f = root / info.name();
  if (!is_file(f)) return std::nullopt;
  const auto ids = pdb_identifiers(f);
  if (!ids) return std::nullopt;
  const SymbolFileInfo found{f.filename().string(), *ids};
  if (!matches(info, found)) return std::nullopt;
  return f.filename().string();
}

class SameDirStore : public Server {
 public:
  SameDirStore(fs::path root, std::string program_name) : root_(std::move(root)), program_name_(std::move(program_name)) {}
  [[nodiscard]] bool store() const override { return true; }
  std::optional<std::string> find(const SymbolFileInfo& info) override {
    if (root_.empty() || !is_dir(root_)) return std::nullopt;
    if (auto r = search_level0(root_, info)) return r;
    if (program_name_.empty()) return std::nullopt;
    for (const std::string& alt : {program_name_ + ".pdb", base_name(program_name_) + ".pdb"}) {
      if (auto r = search_level0(root_, SymbolFileInfo{alt, info.ids})) return r;
    }
    return std::nullopt;
  }
  std::vector<std::pair<std::string, PdbIdentifiers>> find_all(const SymbolFileInfo& info, bool any_age, bool any_id) override {
    std::vector<std::pair<std::string, PdbIdentifiers>> out;
    if (root_.empty() || !is_dir(root_)) return out;
    std::vector<std::string> names{info.name()};
    if (!program_name_.empty()) {
      names.push_back(program_name_ + ".pdb");
      names.push_back(base_name(program_name_) + ".pdb");
    }
    for (const std::string& name : names) {
      for (auto& found : search_level0_all(root_, SymbolFileInfo{name, info.ids}, any_age, any_id)) {
        if (std::ranges::none_of(out, [&](const auto& o) { return o.first == found.first; })) out.push_back(std::move(found));
      }
    }
    return out;
  }
  [[nodiscard]] fs::path file(const std::string& relative) const override { return root_ / relative; }

 private:
  fs::path root_;
  std::string program_name_;
};

class LocalStore : public Server {
 public:
  explicit LocalStore(fs::path root) : root_(std::move(root)) {}
  [[nodiscard]] bool store() const override { return true; }
  std::optional<std::string> find(const SymbolFileInfo& info) override {
    if (level_ < 0) level_ = detect_level();
    if (level_ == 0) return search_level0(root_, info);
    // AbstractSymbolServer.find: the file, or its compressed name, in its unique directory.
    if (info.name().empty()) return std::nullopt;
    std::string dir;
    if (level_ == 1) {
      dir = info.name() + "/";
    } else {
      if (info.name().size() <= 2) return std::nullopt;  // an IOException, logged
      dir = lower(info.name().substr(0, 2)) + "/" + info.name() + "/";
    }
    dir += info.unique_dir_name() + "/";
    for (const std::string& name : {info.name(), compressed_name(info.name())}) {
      if (is_file(root_ / (dir + name))) return dir + name;
    }
    return std::nullopt;
  }
  [[nodiscard]] fs::path file(const std::string& relative) const override { return root_ / relative; }
  /// LocalSymbolStore.find with the options: every unique directory under the name's whose
  /// identifiers match as asked, and the file (or its compressed name) in it.
  std::vector<std::pair<std::string, PdbIdentifiers>> find_all(const SymbolFileInfo& info, bool any_age, bool any_id) override {
    if (level_ < 0) level_ = detect_level();
    if (level_ == 0) return search_level0_all(root_, info, any_age, any_id);
    std::vector<std::pair<std::string, PdbIdentifiers>> out;
    if (info.name().empty() || (level_ == 2 && info.name().size() <= 2)) return out;
    const std::string base = level_ == 1 ? info.name() + "/" : lower(info.name().substr(0, 2)) + "/" + info.name() + "/";
    std::error_code ec;
    std::vector<std::string> subs;
    for (const auto& d : fs::directory_iterator(root_ / base, ec)) {
      if (d.is_directory(ec)) subs.push_back(d.path().filename().string());
    }
    std::ranges::sort(subs);
    for (const std::string& sub : subs) {
      const auto found = from_subdirectory(info.path, sub);
      if (!found || !matches_with(info, found->ids, any_age, any_id)) continue;
      for (const std::string& name : {info.name(), compressed_name(info.name())}) {
        if (is_file(root_ / (base + sub + "/" + name))) {
          out.emplace_back(base + sub + "/" + name, found->ids);
          break;
        }
      }
    }
    return out;
  }

 private:
  /// detectStorageLevel: the control files, else a guess from what the directories hold.
  int detect_level() const {
    if (is_file(root_ / "pingme.txt") && is_dir(root_ / "000admin")) return is_file(root_ / "index2.txt") ? 2 : 1;
    if (holds_pdb_dirs(root_)) return 1;
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(root_, ec)) {
      if (e.is_directory(ec) && e.path().filename().string().size() == 2 && holds_pdb_dirs(e.path())) return 2;
    }
    return 0;
  }
  /// containsPdbSymbolDirsWithFiles.
  static bool holds_pdb_dirs(const fs::path& dir) {
    std::error_code ec;
    for (const auto& d : fs::directory_iterator(dir, ec)) {
      if (!d.is_directory(ec) || !lower(d.path().filename().string()).ends_with(".pdb")) continue;
      for (const auto& f : fs::directory_iterator(d.path(), ec)) {
        if (f.is_directory(ec) && from_subdirectory("doesntmatter", f.path().filename().string()) && is_file(f.path() / d.path().filename())) return true;
      }
    }
    return false;
  }
  fs::path root_;
  int level_ = -1;
};

/// HttpSymbolServer: kept as Ghidra keeps it, but never asked.
class HttpServer : public Server {
 public:
  explicit HttpServer(bool trusted) : trusted_(trusted) {}
  [[nodiscard]] bool trusted() const override { return trusted_; }
  [[nodiscard]] bool remote() const override { return true; }
  std::optional<std::string> find(const SymbolFileInfo&) override { return std::nullopt; }
  [[nodiscard]] fs::path file(const std::string&) const override { return {}; }

 private:
  bool trusted_;
};

/// DisabledSymbolServer: finds nothing.
class DisabledServer : public Server {
 public:
  explicit DisabledServer(std::unique_ptr<Server> delegate) : delegate_(std::move(delegate)) {}
  [[nodiscard]] bool trusted() const override { return delegate_->trusted(); }
  std::optional<std::string> find(const SymbolFileInfo&) override { return std::nullopt; }
  [[nodiscard]] fs::path file(const std::string&) const override { return {}; }

 private:
  std::unique_ptr<Server> delegate_;
};

/// SymbolServerInstanceCreatorRegistry.newSymbolServer: by its creators' priority.
std::unique_ptr<Server> new_server(const std::string& location, const SymbolSearch& search) {
  if (location.empty() || std::ranges::all_of(location, [](unsigned char c) { return std::isspace(c) != 0; })) return nullptr;
  if (location.starts_with("disabled://")) {
    auto delegate = new_server(location.substr(11), search);
    return delegate ? std::make_unique<DisabledServer>(std::move(delegate)) : nullptr;
  }
  const bool bang = location.starts_with("!");
  const std::string rest = bang ? location.substr(1) : location;
  if (rest.starts_with("http://") || rest.starts_with("https://")) return std::make_unique<HttpServer>(bang);
  if (location == ".") return std::make_unique<SameDirStore>(search.program_dir, search.program_name);
  const fs::path dir(location);
  if (dir.is_absolute() && is_dir(dir)) return std::make_unique<LocalStore>(dir);
  return nullptr;
}

/// A minimal read of an XML file's first element: its name and attributes.
std::optional<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> first_element(const fs::path& file) {
  std::ifstream in(file, std::ios::binary);
  if (!in) return std::nullopt;
  std::string text;
  text.resize(64 * 1024);
  in.read(text.data(), static_cast<std::streamsize>(text.size()));
  text.resize(static_cast<std::size_t>(in.gcount()));
  std::size_t i = 0;
  while (true) {
    i = text.find('<', i);
    if (i == std::string::npos || i + 1 >= text.size()) return std::nullopt;
    if (text.compare(i, 4, "<!--") == 0) {
      i = text.find("-->", i);
      if (i == std::string::npos) return std::nullopt;
      continue;
    }
    if (text[i + 1] == '?' || text[i + 1] == '!') {
      i = text.find('>', i);
      if (i == std::string::npos) return std::nullopt;
      continue;
    }
    break;
  }
  ++i;
  std::size_t end = i;
  while (end < text.size() && !std::isspace(static_cast<unsigned char>(text[end])) && text[end] != '>' && text[end] != '/') ++end;
  std::pair<std::string, std::vector<std::pair<std::string, std::string>>> out{text.substr(i, end - i), {}};
  i = end;
  while (i < text.size() && text[i] != '>') {
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) ++i;
    if (i >= text.size() || text[i] == '>' || text[i] == '/') break;
    const std::size_t eq = text.find('=', i);
    if (eq == std::string::npos) return std::nullopt;
    std::string name = text.substr(i, eq - i);
    while (!name.empty() && std::isspace(static_cast<unsigned char>(name.back()))) name.pop_back();
    std::size_t q = eq + 1;
    while (q < text.size() && std::isspace(static_cast<unsigned char>(text[q]))) ++q;
    if (q >= text.size() || (text[q] != '"' && text[q] != '\'')) return std::nullopt;
    const std::size_t close = text.find(text[q], q + 1);
    if (close == std::string::npos) return std::nullopt;
    out.second.emplace_back(std::move(name), text.substr(q + 1, close - q - 1));
    i = close + 1;
  }
  return out;
}

}  // namespace

std::optional<PdbByteReader::Guid> parse_guid(const std::string& text) {
  std::string s = text;
  if (s.starts_with("{") && s.ends_with("}") && s.size() >= 2) s = s.substr(1, s.size() - 2);
  std::string parts[5];
  if (s.size() == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-') {
    parts[0] = s.substr(0, 8);
    parts[1] = s.substr(9, 4);
    parts[2] = s.substr(14, 4);
    parts[3] = s.substr(19, 4);
    parts[4] = s.substr(24);
  } else if (s.size() == 32) {
    parts[0] = s.substr(0, 8);
    parts[1] = s.substr(8, 4);
    parts[2] = s.substr(12, 4);
    parts[3] = s.substr(16, 4);
    parts[4] = s.substr(20);
  } else {
    return std::nullopt;
  }
  PdbByteReader::Guid g;
  const auto d1 = java_parse(parts[0], 16, true);
  const auto d2 = java_parse(parts[1], 16, false);
  const auto d3 = java_parse(parts[2], 16, false);
  const auto d4 = java_parse(parts[3], 16, false);
  if (!d1 || !d2 || !d3 || !d4 || parts[4].size() < 12) return std::nullopt;
  g.data1 = static_cast<std::uint32_t>(*d1);
  g.data2 = static_cast<std::uint16_t>(*d2);
  g.data3 = static_cast<std::uint16_t>(*d3);
  g.data4[0] = static_cast<std::uint8_t>(*d4 >> 8);
  g.data4[1] = static_cast<std::uint8_t>(*d4 & 0xff);
  for (int i = 0; i < 6; ++i) {
    const auto b = java_parse(parts[4].substr(static_cast<std::size_t>(2 * i), 2), 16, false);
    if (!b) return std::nullopt;
    g.data4[2 + i] = static_cast<std::uint8_t>(*b);
  }
  return g;
}

std::string SymbolFileInfo::name() const {
  const auto sep = path.find_last_of("/\\");
  return sep == std::string::npos ? path : path.substr(sep + 1);
}

std::string SymbolFileInfo::unique_name() const {
  if (ids.guid) {
    std::string s = ids.guid->str();
    std::erase(s, '-');
    std::ranges::transform(s, s.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return s;
  }
  char buf[16];
  std::snprintf(buf, sizeof buf, "%08X", static_cast<std::uint32_t>(ids.signature));
  return buf;
}

std::string SymbolFileInfo::unique_dir_name() const {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%x", static_cast<std::uint32_t>(ids.age));
  return unique_name() + buf;
}

bool SymbolFileInfo::exact_match(const SymbolFileInfo& other) const {
  return equals_ignore_case(unique_name(), other.unique_name()) && ids.age == other.ids.age;
}

std::optional<SymbolFileInfo> symbol_file_info(const program::Program& program) {
  const auto get = [&](std::string_view name) { return program.option("Program Information", name); };
  SymbolFileInfo info;
  if (const auto sig = get("PDB Signature")) info.ids.signature = static_cast<std::int32_t>(java_parse(*sig, 16, true).value_or(0));
  if (const auto guid = get("PDB GUID"); guid && !std::ranges::all_of(*guid, [](unsigned char c) { return std::isspace(c) != 0; })) {
    info.ids.guid = parse_guid(*guid);
  }
  if (const auto age = get("PDB Age")) info.ids.age = static_cast<std::int32_t>(java_parse(*age, 16, false).value_or(0));
  if (const auto file = get("PDB File"); file && !std::ranges::all_of(*file, [](unsigned char c) { return std::isspace(c) != 0; })) info.path = *file;
  if (info.ids.signature == 0 && !info.ids.guid && info.path.empty()) return std::nullopt;
  return info;
}

std::optional<PdbIdentifiers> pdb_identifiers(const fs::path& file) {
  const std::string ext = lower(extension(file.filename().string()));
  if (ext == "pdb") {
    try {
      auto provider = formats::ByteProvider::open(file);
      if (!provider) return std::nullopt;
      auto p = formats::pdb::Pdb::parse(std::move(*provider));
      PdbIdentifiers ids{p->version(), p->signature(), p->age(), p->guid()};
      // getIdentifiers: the new DBI header's age wins where it's above zero; a version the
      // parser doesn't know is a PdbException.
      PdbByteReader dbi = p->stream_reader(3, 0, 12);
      if (dbi.limit() >= 8 && dbi.unsigned_int() == 0xffffffffU) {
        const std::uint32_t version = dbi.unsigned_int();
        if (version != 930803 && version != 19960307 && version != 19970606 && version != 19990903 && version != 20091201) return std::nullopt;
        if (dbi.remaining() >= 4) {
          const auto age = static_cast<std::int32_t>(dbi.unsigned_int());
          if (age > 0) ids.age = age;
        }
      }
      return ids;
    } catch (...) {
      return std::nullopt;
    }
  }
  if (ext == "xml") {
    const auto element = first_element(file);
    if (!element || element->first != "pdb") return std::nullopt;
    std::optional<std::string> guid, age;
    for (const auto& [name, value] : element->second) {
      if (name == "guid") guid = value;
      if (name == "age") age = value;
    }
    if (!guid || !age) return std::nullopt;
    PdbIdentifiers ids;
    ids.guid = parse_guid(*guid);
    const auto a = java_parse(*age, 10, false);
    if (!ids.guid || !a) return std::nullopt;
    ids.age = static_cast<std::int32_t>(*a);
    return ids;
  }
  return std::nullopt;
}

SymbolSearch symbol_search(const program::Program& program, std::string storage, std::vector<std::string> search, bool allow_untrusted,
                           const std::string& pdb_name) {
  SymbolSearch s{std::move(storage), std::move(search), allow_untrusted, {}, {}};
  const auto fsrl = program.option("Program Information", "FSRL");
  if (fsrl) {
    const auto sep = fsrl->find_last_of('/');
    std::string name = sep == std::string::npos ? *fsrl : fsrl->substr(sep + 1);
    if (const auto q = name.find('?'); q != std::string::npos) name.resize(q);
    s.program_name = std::move(name);
  }
  if (fsrl && from_container(*fsrl)) {
    // Imported from inside a container: the PDBs beside it there, by the names the store
    // looks for.
    std::vector<std::string> names{s.program_name + ".pdb", base_name(s.program_name) + ".pdb"};
    if (!pdb_name.empty()) names.push_back(pdb_name);
    s.program_dir = beside_in_container(*fsrl, names).value_or(fs::path());
  } else if (const auto exe = program.option("Program Information", "Executable Location")) {
    // FilenameUtils.getFullPath and the FSRL's name.
    const auto sep = exe->find_last_of("/\\");
    s.program_dir = sep == std::string::npos ? fs::path() : fs::path(exe->substr(0, sep + 1));
  }
  return s;
}

bool is_compressed(const std::string& path) { return path.ends_with("_"); }

namespace {
std::mutex unpacker_lock;
std::function<Result<fs::path>(const fs::path&)>& unpacker_hook() {
  static std::function<Result<fs::path>(const fs::path&)> hook;
  return hook;
}
}  // namespace

void set_cab_unpacker(std::function<Result<fs::path>(const fs::path&)> unpacker) {
  const std::lock_guard lock(unpacker_lock);
  unpacker_hook() = std::move(unpacker);
}

Result<fs::path> uncompressed(const fs::path& file) {
  if (!is_compressed(file.filename().string())) return file;
  std::function<Result<fs::path>(const fs::path&)> unpack;
  {
    const std::lock_guard lock(unpacker_lock);
    unpack = unpacker_hook();
  }
  if (!unpack) return fail(Errc::Unsupported, "compressed symbol files (" + file.string() + ") can't be unpacked here");
  auto unpacked = unpack(file);
  if (!unpacked) return std::unexpected(unpacked.error());
  // The one file it holds is the one it's the compressed name of.
  if (!equals_ignore_case(compressed_name(unpacked->filename().string()), file.filename().string())) {
    return fail(Errc::Parse, file.string() + " holds " + unpacked->filename().string() + ", not the file it's named for");
  }
  return *unpacked;
}

std::optional<fs::path> find_pdb(const SymbolFileInfo& info, const SymbolSearch& search, std::string* why) {
  if (info.name().empty()) return std::nullopt;  // "Unable to search for empty filename"
  std::unique_ptr<Server> store = new_server(search.storage, search);
  if (!store || !store->store()) store = std::make_unique<SameDirStore>(search.program_dir, search.program_name);
  std::vector<std::unique_ptr<Server>> servers;
  servers.push_back(std::move(store));
  for (const std::string& location : search.search) {
    std::string trimmed = location;
    while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back()))) trimmed.pop_back();
    while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.front()))) trimmed.erase(0, 1);
    if (auto server = new_server(trimmed, search)) servers.push_back(std::move(server));
  }
  for (const auto& server : servers) {
    if (!server->trusted() && !search.allow_untrusted) continue;
    const auto found = server->find(info);
    if (!found) continue;
    auto file = uncompressed(server->file(*found));
    if (!file) {
      if (why != nullptr) *why = file.error().message;
      return std::nullopt;
    }
    return *file;
  }
  return std::nullopt;
}

std::string_view match_name(PdbCandidate::Match match) {
  switch (match) {
    case PdbCandidate::Match::Exact: return "exact";
    case PdbCandidate::Match::AgeDiffers: return "age differs";
    case PdbCandidate::Match::GuidDiffers: return "GUID differs";
  }
  return "exact";
}

std::vector<PdbCandidate> find_pdbs(const SymbolFileInfo& info, const SymbolSearch& search, bool any_age, bool any_id, bool local_only) {
  std::vector<PdbCandidate> out;
  if (info.name().empty()) return out;
  std::vector<std::pair<std::string, std::unique_ptr<Server>>> servers;
  std::unique_ptr<Server> store = new_server(search.storage, search);
  std::string store_location = search.storage;
  if (!store || !store->store()) {
    store = std::make_unique<SameDirStore>(search.program_dir, search.program_name);
    store_location = ".";
  }
  servers.emplace_back(store_location, std::move(store));
  for (const std::string& location : search.search) {
    std::string trimmed = location;
    while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back()))) trimmed.pop_back();
    while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.front()))) trimmed.erase(0, 1);
    if (auto server = new_server(trimmed, search)) servers.emplace_back(trimmed, std::move(server));
  }
  for (const auto& [location, server] : servers) {
    if (!server->trusted() && !search.allow_untrusted) continue;
    if (local_only && server->remote()) continue;
    for (auto& [relative, ids] : server->find_all(info, any_age, any_id)) {
      PdbCandidate c;
      c.file = server->file(relative);
      c.location = location;
      c.ids = ids;
      c.compressed = is_compressed(relative);
      const SymbolFileInfo found{info.path, ids};
      c.match = !equals_ignore_case(info.unique_name(), found.unique_name()) ? PdbCandidate::Match::GuidDiffers
                : info.ids.age != ids.age                                    ? PdbCandidate::Match::AgeDiffers
                                                                             : PdbCandidate::Match::Exact;
      if (std::ranges::none_of(out, [&](const PdbCandidate& o) { return o.file == c.file; })) out.push_back(std::move(c));
    }
  }
  return out;
}

}  // namespace geryon::analysis::pdb
