#include "ordinals.hh"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <ctime>
#include <fstream>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <system_error>

#include "geryon/base/strings.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/project/naming.hh"

namespace geryon::importer::ordinals {

namespace {

namespace fs = std::filesystem;

/// LibraryLookupTable.filesToDeleteList: static, so files a load that failed before its cleanup
/// had queued go at the next load's cleanup in the process.
std::mutex to_delete_lock;
std::vector<fs::path>& to_delete() {
  static std::vector<fs::path> files;
  return files;
}

/// LibraryLookupTable.cacheMap: static, a FixedSizeHashMap of ten in access order (a LinkedHashMap
/// whose eldest goes once there are more), what's used or put moving to the back.
class TableCache {
 public:
  std::shared_ptr<Table> get(const std::string& key) {
    const auto at = index_.find(key);
    if (at == index_.end()) return nullptr;
    order_.splice(order_.end(), order_, at->second);
    return at->second->second;
  }
  void put(const std::string& key, std::shared_ptr<Table> table) {
    if (const auto at = index_.find(key); at != index_.end()) {
      at->second->second = std::move(table);
      order_.splice(order_.end(), order_, at->second);
      return;
    }
    order_.emplace_back(key, std::move(table));
    index_[key] = std::prev(order_.end());
    while (order_.size() > 10) {
      index_.erase(order_.front().first);
      order_.pop_front();
    }
  }

 private:
  std::list<std::pair<std::string, std::shared_ptr<Table>>> order_;  ///< eldest first
  std::map<std::string, std::list<std::pair<std::string, std::shared_ptr<Table>>>::iterator> index_;
};
std::mutex cache_lock;
TableCache& cache() {
  static TableCache tables;
  return tables;
}

/// TIMESTAMP_FORMAT, "EEE MMM dd HH:mm:ss zzz yyyy", of a file's time in seconds; empty if it has
/// none.
std::string exports_date(const fs::path& file) {
  std::error_code ec;
  const auto mtime = fs::last_write_time(file, ec);
  if (ec) return {};
  const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(std::chrono::clock_cast<std::chrono::system_clock>(mtime));
  const std::time_t t = std::chrono::system_clock::to_time_t(seconds);
  std::tm tm{};
  localtime_r(&t, &tm);
  char buf[64];
  std::strftime(buf, sizeof buf, "%a %b %d %H:%M:%S %Z %Y", &tm);
  return buf;
}

/// Integer.parseInt over the string's chars: one sign first, then what Character.digit takes as
/// a decimal digit (any script's in the BMP), within 32 bits; nothing where it throws.
std::optional<int> parse_int(std::string_view s) {
  std::u32string points;
  if (s.empty() || !project::decode_utf8(s, points)) return std::nullopt;
  std::size_t at = 0;
  const bool negative = points.front() == U'-';
  if (points.front() == U'-' || points.front() == U'+') ++at;
  if (at == points.size()) return std::nullopt;
  std::int64_t value = 0;
  for (; at < points.size(); ++at) {
    const char32_t c = points[at];
    const int digit = c > 0xffff ? -1 : loaders::java_char_digit(static_cast<char16_t>(c), 10);  // a surrogate is no digit
    if (digit < 0) return std::nullopt;
    value = value * 10 + digit;
    if (value > (negative ? 2147483648LL : 2147483647LL)) return std::nullopt;
  }
  return static_cast<int>(negative ? -value : value);
}

/// LibraryLookupTable.stripPossibleExtensionFromFilename: lower case, less its extension, if it has one.
std::string strip_extension(std::string_view filename) {
  const std::size_t dot = filename.rfind('.');
  if (dot != std::string_view::npos && dot > 0) return to_lower(filename.substr(0, dot));
  return std::string(filename);
}

std::string to_upper(std::string_view s) {
  std::string out(s);
  for (char& c : out) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return out;
}

std::string xml_escape(std::string_view s) {
  std::string out;
  for (const char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      default: out.push_back(c);
    }
  }
  return out;
}

}  // namespace

std::string size_dir(int size) {
  switch (size) {
    case 64: return "win64";
    case 32: return "win32";
    case 16: return "win16";
    default: return "win_unsupported";
  }
}

int ordinal_value(std::string_view name) {
  constexpr std::string_view kPrefix = "Ordinal_";
  if (!name.starts_with(kPrefix)) return -1;
  return parse_int(name.substr(kPrefix.size())).value_or(-1);
}

// --- Table -----------------------------------------------------------------------------------

Table::Table(std::string table_name, int table_size) : name(to_lower(table_name)), size(table_size), temp_purge(table_size <= 32 ? -1 : 0) {}

void Table::add(Export e) {
  if (e.forward_library && !e.forward_library->empty() && *e.forward_library != name) forwards.insert(*e.forward_library);
  all_.push_back(std::move(e));
  const std::size_t i = all_.size() - 1;
  exports_.push_back(i);
  by_ordinal_[all_[i].ordinal] = i;
  by_name_[all_[i].name.value_or("")] = i;
}

Result<Table> Table::read(const fs::path& file, int size) {
  auto root = lang::read_xml(file);
  if (!root) return fail(Errc::Io, root.error().message);
  const std::string* n = root->attr("NAME");
  if (n == nullptr) return fail(Errc::Io, "Missing NAME attribute: " + file.string());
  Table t(*n, size);
  t.temp_purge = size <= 32 ? -1 : 0;
  if (const std::string* v = root->attr("VERSION")) t.version = *v;
  for (const lang::XmlNode& x : root->children) {
    const auto text = [&](const char* key) -> std::optional<std::string> {
      const std::string* v = x.attr(key);
      return v != nullptr ? std::optional<std::string>(*v) : std::nullopt;
    };
    // Integer.parseInt's, ORDINAL's first: its message names what it couldn't read.
    const auto number = [&](const char* key) -> Result<int> {
      const std::optional<std::string> v = text(key);
      if (!v) return fail(Errc::Parse, "Cannot parse null string");  // JDK 25's and later
      const auto n = parse_int(*v);
      if (!n) return fail(Errc::Parse, "For input string: \"" + *v + "\"");
      return *n;
    };
    const auto ordinal = number("ORDINAL");
    if (!ordinal) return std::unexpected(ordinal.error());
    const auto purge = number("PURGE");
    if (!purge) return std::unexpected(purge.error());
    Export e;
    e.ordinal = *ordinal;
    e.name = text("NAME");
    e.purge = *purge;
    e.comment = text("COMMENT");
    e.forward_library = text("FOWARDLIBRARY");
    e.forward_symbol = text("FOWARDSYMBOL");
    e.no_return = text("NO_RETURN") == std::optional<std::string>("y");
    t.add(std::move(e));
  }
  return t;
}

void Table::apply_ordinal_file(const fs::path& file, bool add_missing) {
  std::ifstream in(file);
  if (!in) return;
  std::size_t ordinal_end = 0, name_start = 0;
  bool columns = false;
  for (std::string line; std::getline(in, line);) {
    if (!columns && trim(line).starts_with("ordinal")) {
      const std::size_t at = line.find("ordinal");
      if (at == std::string::npos) continue;
      ordinal_end = at + 7;
      const std::size_t n = line.find("name");
      if (n == std::string::npos || n < 1) break;  // "Failed to parse ordinal symbol file"
      name_start = n;
      columns = true;
      continue;
    }
    if (!columns) continue;
    if (const std::size_t semi = line.find(';'); semi != std::string::npos) line.resize(semi);
    if (line.size() < name_start) continue;
    const auto ordinal = parse_int(trim(std::string_view(line).substr(0, std::min(ordinal_end, line.size()))));
    if (!ordinal) break;
    std::string text(trim(std::string_view(line).substr(name_start)));
    if (text.empty()) break;
    if (text.starts_with("[NONAME]")) text = std::string(trim(std::string_view(text).substr(8)));
    if (const std::size_t space = text.find(' '); space != std::string::npos && space > 0) text.resize(space);
    if (text.empty()) continue;
    if (const auto it = by_ordinal_.find(*ordinal); it != by_ordinal_.end()) {
      // The old name goes from symMap, and the new one isn't put there.
      by_name_.erase(all_[it->second].name.value_or(""));
      all_[it->second].name = text;
    } else if (add_missing) {
      Export e;
      e.ordinal = *ordinal;
      e.name = text;
      e.purge = temp_purge;
      all_.push_back(std::move(e));
      by_name_[text] = all_.size() - 1;
      by_ordinal_[*ordinal] = all_.size() - 1;
    }
  }
}

Export* Table::by_ordinal(int ordinal) {
  const auto it = by_ordinal_.find(ordinal);
  return it == by_ordinal_.end() ? nullptr : &all_[it->second];
}

Export* Table::by_name(const std::string& n) {
  const auto it = by_name_.find(n);
  return it == by_name_.end() ? nullptr : &all_[it->second];
}

std::vector<Export*> Table::listed() {
  std::vector<Export*> out;
  for (const std::size_t i : exports_) out.push_back(&all_[i]);
  return out;
}

std::string Table::cache_key() const { return to_lower(strip_extension(name)) + ":" + std::to_string(size); }

Result<void> Table::write(const fs::path& out, const fs::path& input, const std::string& lversion) const {
  std::error_code ec;
  const std::string date = exports_date(input);
  std::ostringstream x;
  x << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
  x << "<LIBRARY NAME=\"" << xml_escape(name) << "\" PATH=\"" << xml_escape(fs::absolute(input, ec).string()) << "\" DATE=\"" << xml_escape(date) << "\" VERSION=\""
    << xml_escape(lversion) << "\">\n";
  for (const std::size_t i : exports_) {
    const Export& e = all_[i];
    x << "    <EXPORT ORDINAL=\"" << e.ordinal << "\" NAME=\"" << xml_escape(e.name.value_or("")) << "\" PURGE=\"" << e.purge << "\" COMMENT=\""
      << xml_escape(e.comment.value_or("")) << "\"";
    if (e.no_return) x << " NO_RETURN=\"y\"";
    if (e.forward_library) x << " FOWARDLIBRARY=\"" << xml_escape(*e.forward_library) << "\" FOWARDSYMBOL=\"" << xml_escape(e.forward_symbol.value_or("")) << "\"";
    x << " />\n";
  }
  x << "</LIBRARY>\n";
  fs::create_directories(out.parent_path(), ec);
  std::ofstream f(out, std::ios::binary | std::ios::trunc);
  // FileOutputStream's FileNotFoundException: the path and the system's reason.
  if (!f) return fail(Errc::Io, out.string() + " (" + std::strerror(errno) + ")");
  f << x.str();
  f.close();
  // A write's or the close's IOException: the system's reason alone.
  if (!f) return fail(Errc::Io, std::strerror(errno));
  return {};
}

// --- Hints -----------------------------------------------------------------------------------

std::optional<std::string> Hints::attribute(int ordinal, const std::string& n, std::string_view attr) const {
  for (const auto* list : {by_ordinal_.contains(ordinal) ? &by_ordinal_.at(ordinal) : nullptr, by_name_.contains(n) ? &by_name_.at(n) : nullptr}) {
    if (list == nullptr) continue;
    for (const auto& [key, value] : *list) {
      if (key == attr) return value;
    }
  }
  return std::nullopt;
}

// --- Lookup ----------------------------------------------------------------------------------

std::vector<fs::path> Lookup::user_dirs(int size) const {
  // Where new files go first, then the other user directory.
  std::vector<fs::path> out;
  const fs::path& first = dirs_.write_ghidra ? dirs_.ghidra_user : dirs_.own;
  const fs::path& second = dirs_.write_ghidra ? dirs_.own : dirs_.ghidra_user;
  for (const fs::path* d : {&first, &second}) {
    if (!d->empty()) out.push_back(*d / size_dir(size));
  }
  return out;
}

std::optional<fs::path> Lookup::existing(std::string_view dll, std::string_view extension, int size) const {
  const std::string stripped = to_lower(strip_extension(dll)) + std::string(extension);
  const std::string whole = to_lower(dll) + std::string(extension);
  std::vector<fs::path> dirs = user_dirs(size);
  if (!dirs_.shipped.empty()) dirs.push_back(dirs_.shipped / size_dir(size));
  std::error_code ec;
  for (const fs::path& d : dirs) {
    for (const fs::directory_entry& e : fs::directory_iterator(d, ec)) {
      const std::string n = to_lower(e.path().filename().string());
      if (n == stripped || n == whole) return e.path();
    }
  }
  return std::nullopt;
}

Table* Lookup::table(std::string_view dll, int size, loaders::MessageLog* log) {
  const std::string key = to_lower(strip_extension(dll)) + ":" + std::to_string(size);
  const std::lock_guard held(cache_lock);
  const auto give = [&](std::shared_ptr<Table> t) {
    held_.push_back(t);
    return t.get();
  };
  if (std::shared_ptr<Table> cached = cache().get(key)) {
    if (log != nullptr) log->append("Applying cached symbols from " + std::string(dll));
    return give(std::move(cached));
  }
  const auto exports = existing(dll, ".exports", size);
  if (exports) {
    if (log != nullptr) log->append("Applying " + exports->string());
    auto t = Table::read(*exports, size);
    if (t) {
      auto made = std::make_shared<Table>(std::move(*t));
      cache().put(made->cache_key(), made);
      return give(std::move(made));
    }
    if (t.error().code == Errc::Parse) throw NumberFormatError(t.error().message);  // past getSymbolTable's catch (IOException)
  }
  if (const auto file = existing(dll, ".ord", size)) {
    // getSymbolTable logs `file` again, the .exports file it found or null.
    if (log != nullptr) log->append("Applying " + (exports ? exports->string() : std::string("null")));
    auto made = std::make_shared<Table>(std::string(dll), size);
    made->apply_ordinal_file(*file, true);
    cache().put(made->cache_key(), made);
    return give(std::move(made));
  }
  return nullptr;
}

bool Lookup::exact_match(const fs::path& library_file, int size) const {
  const auto file = existing(library_file.filename().string(), ".exports", size);
  if (!file) return false;
  auto root = lang::read_xml(*file);
  if (!root || root->name != "LIBRARY") return false;  // the parse's exception, caught
  const std::string* path = root->attr("PATH");
  const std::string* date = root->attr("DATE");
  if (path == nullptr || date == nullptr) return false;
  // TIMESTAMP_FORMAT.parse back to an instant, against the file's time in seconds.
  const auto when = loaders::parse_java_date(*date);
  std::error_code ec;
  const auto mtime = fs::last_write_time(library_file, ec);
  if (!when || ec) return false;
  const auto seconds = std::chrono::time_point_cast<std::chrono::seconds>(std::chrono::clock_cast<std::chrono::system_clock>(mtime));
  return *when == static_cast<std::int64_t>(seconds.time_since_epoch().count()) * 1000 && to_lower(*path) == to_lower(fs::absolute(library_file, ec).string());
}

Hints Lookup::hints(std::string_view library, int size) const {
  Hints h;
  const auto file = existing(to_upper(library), ".hints", size);
  if (!file) return h;
  auto root = lang::read_xml(*file);
  if (!root || root->name != "LIBRARY_HINTS") return h;
  // What's read before a bad element or attribute stays (the exception ends the reading).
  for (const lang::XmlNode& x : root->children) {
    if (x.name != "HINT") return h;
    const std::string* attr = x.attr("ATTR");
    if (attr == nullptr) return h;
    const std::string* v = x.attr("VALUE");
    const std::string value = v != nullptr ? *v : std::string();  // a missing VALUE is a null, never "y"
    if (const std::string* o = x.attr("ORDINAL")) {
      const auto ordinal = parse_int(*o);
      if (!ordinal) return h;
      h.by_ordinal_[*ordinal].emplace_back(*attr, value);
    }
    if (const std::string* n = x.attr("NAME")) h.by_name_[*n].emplace_back(*attr, value);
  }
  return h;
}

Result<fs::path> Lookup::create(Table table, std::string_view program_name, int size, bool keep, const fs::path& executable, const std::string& version) {
  const std::vector<fs::path> dirs = user_dirs(size);
  if (dirs.empty()) return fail(Errc::NotFound, "no symbols directory to write to");
  const fs::path file = dirs.front() / (to_lower(strip_extension(program_name)) + ".exports");
  // Cached as soon as it's made: what follows changes the table the cache holds, and a write
  // that fails leaves it there.
  auto made = std::make_shared<Table>(std::move(table));
  {
    const std::lock_guard held(cache_lock);
    cache().put(made->cache_key(), made);
  }
  if (!keep) {
    const std::lock_guard held(to_delete_lock);
    to_delete().push_back(file);
  } else {
    made->version = version;
  }
  // Any name definition file applies.
  if (const auto ord = existing(program_name, ".ord", size)) made->apply_ordinal_file(*ord, false);
  // write's getPurge and hasNoReturn, export by export: a forward's resolved (its library's table
  // looked up and cached) before the file is written, and written as resolved.
  for (Export* e : made->listed()) {
    (void)purge(*e, size);
    (void)no_return(*e, size);
  }
  if (auto r = made->write(file, executable, version); !r) return std::unexpected(r.error());
  return file;
}

void Lookup::resolve_forward(Export& e, int size) {
  e.purge = -2;
  Table* lib = table(*e.forward_library, size, nullptr);
  if (lib == nullptr) return;
  Export* target = lib->by_name(e.forward_symbol.value_or(""));
  if (target == nullptr) return;
  e.purge = purge(*target, size);
  if (e.purge != -1) e.no_return = no_return(*target, size);
}

int Lookup::purge(Export& e, int size) {
  if (e.forward_library && e.purge == -1) resolve_forward(e, size);
  if (e.purge == -2) e.purge = -1;
  return e.purge;
}

bool Lookup::no_return(Export& e, int size) {
  if (e.forward_library && e.purge == -1) resolve_forward(e, size);
  if (e.purge == -2) e.purge = -1;
  return e.no_return;
}

void Lookup::cleanup() {
  const std::lock_guard held(to_delete_lock);
  std::error_code ec;
  for (const fs::path& f : to_delete()) fs::remove(f, ec);
  to_delete().clear();
}

}  // namespace geryon::importer::ordinals
