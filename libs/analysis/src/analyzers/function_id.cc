// FidAnalyzer and what it runs (Ghidra's FunctionID module): FidFileManager's databases, the
// shipped .fidbf files and those the settings add, less the inactive ones; FidService's
// hasher over each function's instructions (MessageDigestFidHasher, X86InstructionSkipper);
// FidProgramSeeker's search of every function with its callers and callees; MatchNameAnalysis
// and NameVersions; and ApplyFidEntriesCommand's labels, plate comments and bookmarks. The
// databases are read in place through libs/formats. FidPlugin, which makes and manages
// databases, is libs/ui's Function ID tab and geryon-cli fid.

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "analyzers.hh"
#include "geryon/base/java_char.hh"
#include "geryon/base/log.hh"
#include "geryon/compat/compat.hh"
#include "geryon/demangle/gnu.hh"
#include "geryon/demangle/microsoft.hh"
#include "geryon/analysis/fid.hh"
#include "geryon/edit/editor.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;
namespace fid = formats::fid;

constexpr const char* kName = "Function ID";
constexpr const char* kBookmarksOption = "Create Analysis Bookmarks";
constexpr const char* kIgnoreFiltersOption = "Ignore Database Filters";
constexpr const char* kAlwaysApplyOption = "Always Apply FID Labels";
constexpr const char* kScoreOption = "Instruction Count Threshold";
constexpr const char* kMultiMatchOption = "Multiple Match Threshold";

// ApplyFidEntriesCommand's constants.
constexpr const char* kFidConflict = "FID_conflict:";
constexpr const char* kBookmarkCategory = "Function ID Analyzer";
constexpr const char* kConflictBookmarkCategory = "Function ID Conflict";
constexpr std::size_t kMultipleMatchLimit = 10;
constexpr std::size_t kMultipleLibraryLimit = 5;
constexpr std::size_t kMaxParentsForScore = 500;  // FidProgramSeeker.MAX_NUM_PARENTS_FOR_SCORE

/// String.compareTo: by UTF-16 units, which for ASCII is by bytes.
struct JavaLess {
  bool operator()(const std::string& a, const std::string& b) const {
    const bool ascii = std::ranges::all_of(a, [](char c) { return static_cast<unsigned char>(c) < 0x80; }) &&
                       std::ranges::all_of(b, [](char c) { return static_cast<unsigned char>(c) < 0x80; });
    if (ascii) return a < b;
    return java_char::utf16(a) < java_char::utf16(b);
  }
};
using NameSet = std::set<std::string, JavaLess>;

/// replaceFirst("_*", ""): the leading underscores gone.
std::string strip_underscores(const std::string& name) { return name.substr(std::min(name.find_first_not_of('_'), name.size())); }

// --- FidFileManager ----------------------------------------------------------------------------

/// java.io.File's path on Unix: no repeated '/', none at the end.
std::string java_file_path(std::string_view path) {
  std::string out;
  for (const char c : path) {
    if (c == '/' && !out.empty() && out.back() == '/') continue;
    out += c;
  }
  if (out.size() > 1 && out.back() == '/') out.pop_back();
  return out;
}

/// Path.fromPathString: $GHIDRA_HOME is the application root (the install's Ghidra directory),
/// $USER_HOME the user's home directory.
std::string from_path_string(const std::string& path, const std::filesystem::path& install) {
  constexpr std::string_view kGhidraHome = "$GHIDRA_HOME", kUserHome = "$USER_HOME";
  if (path.starts_with(kGhidraHome)) {
    // new ResourceFile(root, relativePath): a child path starting with '/' follows the root's.
    const std::string root = java_file_path((install / "Ghidra").string());
    const std::string relative = java_file_path(path.substr(kGhidraHome.size()));
    if (relative.empty()) return root;
    return java_file_path(root + (relative.front() == '/' ? "" : "/") + relative);
  }
  if (path.starts_with(kUserHome)) {
    const char* home = std::getenv("HOME");  // System.getProperty("user.home")
    return java_file_path(std::string(home != nullptr ? home : "") + path.substr(kUserHome.size()));
  }
  return java_file_path(path);
}

/// A database and the keys of its libraries (LibrariesTable.getLibraryByID's answers, which a
/// read-only database never changes).
struct QueryDatabase {
  const fid::Database* db = nullptr;
  std::set<std::int64_t> libraries;
};

/// A FidFile and its open database.
struct FidFile {
  std::string file;  ///< as java.io.File holds it, what equality goes by
  bool installed = false;
  bool active = true;
  std::unique_ptr<fid::Database> db;
  fid::Filter filter;  ///< supportedLanguages
  std::set<std::int64_t> libraries;
};

/// FidFileManager.loadFidFiles, for one run: the install's databases, then the users', each kept
/// if it opens (isValidFile), then those the inactive setting names set inactive.
class FidFiles {
 public:
  explicit FidFiles(const Manager& manager) : FidFiles(manager.install(), manager.function_id_added(), manager.function_id_inactive()) {}
  FidFiles(const std::filesystem::path& install, const std::vector<std::string>& added, const std::vector<std::string>& inactive) {
    find_delivered(install);
    // restoreFromPreferences.
    for (const std::string& file : files_from(added, install)) add(file, false);
    const std::vector<std::string> excluded = files_from(inactive, install);
    for (FidFile& f : files_) {
      if (std::ranges::find(excluded, f.file) != excluded.end()) f.active = false;
    }
  }

  [[nodiscard]] const std::vector<FidFile>& files() const { return files_; }
  [[nodiscard]] const std::vector<std::pair<std::string, std::string>>& failed() const { return failed_; }

  /// canQuery.
  [[nodiscard]] bool can_query(const fid::ProgramId& program) const {
    return std::ranges::any_of(files_, [&](const FidFile& f) { return f.active && f.filter.test(program); });
  }
  /// FidQueryService's databases: the active ones whose filters let the program through.
  [[nodiscard]] std::vector<QueryDatabase> query(const fid::ProgramId& program) const {
    std::vector<QueryDatabase> out;
    for (const FidFile& f : files_) {
      if (f.active && f.filter.test(program)) out.push_back({f.db.get(), f.libraries});
    }
    return out;
  }

 private:
  /// findDeliveredFidFiles: Application.findFilesByExtensionInApplication(".fidbf"), each module's
  /// data directory searched through, in path order.
  void find_delivered(const std::filesystem::path& install) {
    std::vector<std::filesystem::path> found;
    std::error_code ec;
    for (const auto& group : std::filesystem::directory_iterator(install / "Ghidra", ec)) {
      for (const auto& module : std::filesystem::directory_iterator(group.path(), ec)) {
        const std::filesystem::path data = module.path() / "data";
        if (!std::filesystem::is_directory(data, ec)) continue;
        for (auto it = std::filesystem::recursive_directory_iterator(data, ec); !ec && it != std::filesystem::recursive_directory_iterator(); it.increment(ec)) {
          if (it->path().extension() == ".fidbf" && it->is_regular_file(ec)) found.push_back(it->path());
        }
      }
    }
    std::ranges::sort(found);
    for (const auto& file : found) add(java_file_path(file.string()), true);
  }

  /// getFilesFromPreference: each path as Path reads it, if it's there.
  static std::vector<std::string> files_from(const std::vector<std::string>& setting, const std::filesystem::path& install) {
    std::vector<std::string> out;
    for (const std::string& raw : setting) {
      // String.trim: what's at or below a space, at either end.
      const auto kept = [](char c) { return static_cast<unsigned char>(c) > ' '; };
      const auto first = std::ranges::find_if(raw, kept);
      if (first == raw.end()) continue;
      const auto last = std::ranges::find_if(raw.rbegin(), raw.rend(), kept).base();
      const std::string path(first, last);
      const std::string file = from_path_string(path, install);
      std::error_code ec;
      if (!std::filesystem::exists(file, ec)) continue;
      if (std::ranges::find(out, file) == out.end()) out.push_back(file);  // a HashSet<File>
    }
    return out;
  }

  /// A FidFile kept if it opens, and once (the set's equality is the file's).
  void add(const std::string& file, bool installed) {
    if (std::ranges::any_of(files_, [&](const FidFile& f) { return f.file == file; })) return;
    auto db = fid::Database::open(file, installed);
    if (!db) {
      // isValidFile: Msg.showError for a VersionException, Msg.error for the rest.
      log_error("analysis", "Failed to open FidDb: {}: {}", file, db.error().message);
      failed_.emplace_back(file, db.error().message);
      return;
    }
    auto libraries = (*db)->libraries();
    if (!libraries) {
      // getAllLibraries: Msg.error, and no libraries.
      log_error("analysis", "Error in FID database {}: {}", file, libraries.error().message);
      libraries = std::vector<fid::LibraryRecord>{};
    }
    FidFile f;
    f.file = file;
    f.installed = installed;
    f.db = std::move(*db);
    f.filter = fid::Filter(*libraries);
    for (const fid::LibraryRecord& r : *libraries) f.libraries.insert(r.id);
    files_.push_back(std::move(f));
  }

  std::vector<FidFile> files_;
  std::vector<std::pair<std::string, std::string>> failed_;
};

/// FidProgramID(program, ignoreCompilerSpec).
fid::ProgramId program_id(const program::Program& p, bool ignore_compiler_spec) {
  fid::ProgramId id;
  id.language = p.language_id();
  if (ignore_compiler_spec) return id;
  id.compiler = p.compiler_spec_id();
  // getSourceLanguageIDs: the "Source Languages" option's names, split at commas.
  std::set<std::string> sources;
  const std::string value = p.option("Program Information", "Source Languages").value_or("");
  std::size_t at = 0;
  while (at <= value.size()) {
    const std::size_t comma = std::min(value.find(',', at), value.size());
    std::string entry = value.substr(at, comma - at);
    const std::size_t first = entry.find_first_not_of(' ');
    if (first != std::string::npos) sources.insert(entry.substr(first, entry.find_last_not_of(' ') - first + 1));
    at = comma + 1;
  }
  id.sources = std::move(sources);
  return id;
}

// --- FidQueryService ---------------------------------------------------------------------------

/// A FunctionRecord with the database it came from.
struct Record {
  const fid::Database* db = nullptr;
  fid::FunctionRecord record;
};

/// FidQueryService over the databases for a program. A database's read errors are Msg.error's,
/// and the query goes on as if it found nothing there.
class QueryService {
 public:
  explicit QueryService(std::vector<QueryDatabase> dbs) : dbs_(std::move(dbs)) {}

  /// findFunctionsByFullHash: each database's in turn.
  [[nodiscard]] std::vector<Record> functions_by_full_hash(std::int64_t hash) const {
    std::vector<Record> out;
    for (const QueryDatabase& q : dbs_) {
      const fid::Database* db = q.db;
      auto found = db->functions_by_full_hash(hash);
      if (!found) {
        log_error("analysis", "Serious problem searching for FID Functions by full hash: {}", found.error().message);
        continue;
      }
      for (fid::FunctionRecord& r : *found) out.push_back({db, std::move(r)});
    }
    return out;
  }
  /// getSuperiorFullRelation: asked of the databases holding the function's library.
  [[nodiscard]] bool superior_relation(const Record& superior, const fid::HashQuad& inferior) const {
    for (const QueryDatabase& q : dbs_) {
      if (!q.libraries.contains(superior.record.library_id)) continue;
      auto r = q.db->superior_relation(superior.record, inferior.full_hash);
      if (r && *r) return true;
    }
    return false;
  }
  /// getInferiorFullRelation.
  [[nodiscard]] bool inferior_relation(const fid::HashQuad& superior, const Record& inferior) const {
    for (const QueryDatabase& q : dbs_) {
      if (!q.libraries.contains(inferior.record.library_id)) continue;
      auto r = q.db->inferior_relation(superior.full_hash, inferior.record);
      if (r && *r) return true;
    }
    return false;
  }
  /// getLibraryForFunction: the first database's that has it.
  [[nodiscard]] std::optional<fid::LibraryRecord> library_for(const Record& function) const {
    for (const QueryDatabase& q : dbs_) {
      if (!q.libraries.contains(function.record.library_id)) continue;
      auto r = q.db->library(function.record.library_id);
      if (r && *r) return **r;
    }
    return std::nullopt;
  }
  /// FunctionRecord.getName: from its own database's strings.
  [[nodiscard]] static std::optional<std::string> name(const Record& function) {
    auto r = function.db->string(function.record.name_id);
    if (!r) return std::nullopt;
    return *r;
  }

 private:
  std::vector<QueryDatabase> dbs_;
};

// --- FidHasher ---------------------------------------------------------------------------------

/// FidService.getHasher's (fid.hh).
using ProgramHasher = FidHasher;

// --- FidProgramSeeker --------------------------------------------------------------------------

/// HashMatch, with the FidMatch's library once it's found.
struct HashMatch {
  Record function;
  float primary = 0, child = 0, parent = 0;
  std::optional<fid::LibraryRecord> library;
  [[nodiscard]] float overall() const { return primary + child + parent; }
};

/// FidSearchResult: a function and its matches.
struct SearchResult {
  Address entry;
  std::int64_t function = 0;
  std::vector<HashMatch> matches;
};

/// HashFamily: a function's hash, and its callees' and callers', unique by full hash in the order
/// they were met (LinkedHashMap.put keeps a key's first place and takes the last value).
struct HashFamily {
  fid::HashQuad hash;
  std::vector<fid::HashQuad> children, parents;
  static void put(std::vector<fid::HashQuad>& list, const fid::HashQuad& quad) {
    const auto it = std::ranges::find_if(list, [&](const fid::HashQuad& q) { return q.full_hash == quad.full_hash; });
    if (it == list.end()) {
      list.push_back(quad);
    } else {
      *it = quad;
    }
  }
};

class Seeker {
 public:
  Seeker(Manager& manager, const QueryService& service, float threshold) : m_(manager), service_(service), hasher_(manager), threshold_(threshold) {}

  /// search: every function in address order, those with matches. False if canceled.
  bool search(std::vector<SearchResult>& out) {
    for (const auto& [entry, f] : m_.model().functions().entries()) {
      if (m_.monitor().canceled()) return false;
      auto family = family_of(*f);
      if (!family) continue;
      std::vector<HashMatch> matches = lookup(*family);
      if (matches.empty()) continue;
      // processMatches: those as good as the best; then each one's library.
      const float best = matches.front().overall();
      std::size_t keep = 1;
      while (keep < matches.size() && !(matches[keep].overall() < best)) ++keep;
      matches.resize(keep);
      for (HashMatch& h : matches) h.library = service_.library_for(h.function);
      out.push_back({entry, f->id, std::move(matches)});
    }
    return true;
  }

 private:
  /// getChildren(function, true): the functions its calls reach, a thunk's own target in its
  /// place, each called address once.
  std::vector<const program::Function*> children(const program::Function& f) {
    listing::ListingModel& model = m_.model();
    std::vector<const program::Function*> out;
    std::set<Address> done;
    const auto& from = model.references().from();
    std::vector<std::pair<Address, Address>> body = f.body;
    std::ranges::sort(body);
    for (const auto& [first, last] : body) {
      for (auto it = from.lower_bound(first); it != from.end() && it->first <= last; ++it) {
        for (const program::Reference& r : it->second) {
          if (!program::flow_type_info(model.ref_type_name(r.type)).call || done.contains(r.to)) continue;
          const program::Function* child = r.to.space != nullptr && r.to.space->type == program::SpaceType::External ? model.function_at(r.to)
                                                                                                                        : model.function_containing(r.to);
          if (child == nullptr) continue;
          child = thunked_end(child);
          if (child == nullptr) continue;
          out.push_back(child);
          done.insert(r.to);
        }
      }
    }
    return out;
  }

  /// getThunkedFunction(true).
  const program::Function* thunked_end(const program::Function* f) const {
    const program::FunctionManager& functions = m_.model().functions();
    for (int hops = 0; f != nullptr && f->thunked && hops < 64; ++hops) f = functions.find(*f->thunked);
    return f;
  }

  /// getParents(function, true): the functions whose calls reach its entry or its thunks' entries,
  /// each once.
  std::vector<const program::Function*> parents(const program::Function& f) {
    listing::ListingModel& model = m_.model();
    std::vector<Address> targets{f.entry};
    if (const std::vector<std::int64_t>* thunks = model.symbols().thunks_to(f.id)) {
      for (const std::int64_t id : *thunks) {
        if (const program::Symbol* s = model.symbols().find(id)) targets.push_back(s->address);
      }
    }
    std::vector<const program::Function*> out;
    std::set<Address> done;
    const auto& to = model.references().to();
    for (const Address& target : targets) {
      const auto it = to.find(target);
      if (it == to.end()) continue;
      for (const program::ReferenceTable::Source& s : it->second) {
        if (!s.from.valid() || !program::flow_type_info(model.ref_type_name(s.type)).call) continue;
        const program::Function* parent = model.function_containing(s.from);
        if (parent == nullptr || done.contains(parent->entry)) continue;
        out.push_back(parent);
        done.insert(parent->entry);
      }
    }
    return out;
  }

  /// getFamily.
  std::optional<HashFamily> family_of(const program::Function& f) {
    auto hash = hasher_.hash(f);
    if (!hash) return std::nullopt;
    HashFamily family{*hash, {}, {}};
    for (const program::Function* child : children(f)) {
      if (auto h = hasher_.hash(*child)) HashFamily::put(family.children, *h);
    }
    for (const program::Function* parent : parents(f)) {
      if (auto h = hasher_.hash(*parent)) HashFamily::put(family.parents, *h);
    }
    return family;
  }

 public:
  /// For Explain Function ID: a function's family (none where it can't be hashed).
  std::optional<HashFamily> family(const program::Function& f) { return family_of(f); }
  /// Every record of the family's full hash with its scores, and why scoreMatch drops it, if it
  /// does: none for one it keeps.
  struct Judged {
    Record function;
    bool specific = false;
    float primary = 0, child = 0, parent = 0;
    std::optional<std::string> dropped;
  };
  std::vector<Judged> judge(const HashFamily& family) {
    std::vector<Judged> out;
    for (Record& r : service_.functions_by_full_hash(family.hash.full_hash)) {
      Judged j;
      const fid::FunctionRecord& f = r.record;
      j.specific = f.hash.specific_hash == family.hash.specific_hash;
      int function_units = f.hash.code_unit_size;
      if (f.auto_pass() && function_units < fid::kMediumHashCodeUnitLength) function_units = fid::kMediumHashCodeUnitLength;
      int child_units = 0, parent_units = 0;
      for (const fid::HashQuad& child : family.children) {
        if (service_.superior_relation(r, child)) child_units += child.code_unit_size;
      }
      if (family.parents.size() < kMaxParentsForScore) {
        for (const fid::HashQuad& parent : family.parents) {
          if (service_.inferior_relation(parent, r)) parent_units += parent.code_unit_size;
        }
      }
      j.primary = static_cast<float>(static_cast<double>(static_cast<float>(function_units)) + 0.67 * (j.specific ? f.hash.specific_hash_additional_size : 0));
      j.child = static_cast<float>(child_units);
      j.parent = static_cast<float>(parent_units);
      if (f.auto_fail()) {
        j.dropped = "flagged auto-fail";
      } else if (f.force_specific() && !j.specific) {
        j.dropped = "flagged force-specific, and its specific hash differs";
      } else if (f.force_relation() && child_units == 0) {
        j.dropped = "flagged force-relation, and none of the function's callees is a callee of it";
      } else if (j.primary + j.child + j.parent < threshold_) {
        j.dropped = "scores under the Instruction Count Threshold";
      }
      j.function = std::move(r);
      out.push_back(std::move(j));
    }
    return out;
  }

 private:
  /// lookupFamily: the scored records of the full hash, most significant first (a stable sort).
  std::vector<HashMatch> lookup(const HashFamily& family) {
    std::vector<HashMatch> out;
    for (Record& r : service_.functions_by_full_hash(family.hash.full_hash)) {
      if (auto match = score(std::move(r), family)) out.push_back(std::move(*match));
    }
    std::ranges::stable_sort(out, [](const HashMatch& a, const HashMatch& b) { return a.overall() > b.overall(); });
    return out;
  }

  /// scoreMatch.
  std::optional<HashMatch> score(Record r, const HashFamily& family) {
    const fid::FunctionRecord& f = r.record;
    if (f.auto_fail()) return std::nullopt;
    int function_units = f.hash.code_unit_size;
    int specific_units = 0;
    bool specific = false;
    if (f.hash.specific_hash == family.hash.specific_hash) {
      specific_units = f.hash.specific_hash_additional_size;
      specific = true;
    }
    if (f.force_specific() && !specific) return std::nullopt;
    if (f.auto_pass() && function_units < fid::kMediumHashCodeUnitLength) function_units = fid::kMediumHashCodeUnitLength;
    int child_units = 0;
    for (const fid::HashQuad& child : family.children) {
      if (service_.superior_relation(r, child)) child_units += child.code_unit_size;
    }
    if (f.force_relation() && child_units == 0) return std::nullopt;
    int parent_units = 0;
    if (family.parents.size() < kMaxParentsForScore) {
      for (const fid::HashQuad& parent : family.parents) {
        if (service_.inferior_relation(parent, r)) parent_units += parent.code_unit_size;
      }
    }
    // Each specific constant is worth 2/3 of a code unit, worked out as a double.
    auto function_score = static_cast<float>(function_units);
    function_score = static_cast<float>(static_cast<double>(function_score) + 0.67 * specific_units);
    const auto child_score = static_cast<float>(child_units);
    const auto parent_score = static_cast<float>(parent_units);
    if (function_score + child_score + parent_score < threshold_) return std::nullopt;
    return HashMatch{std::move(r), function_score, child_score, parent_score, std::nullopt};
  }

  Manager& m_;
  const QueryService& service_;
  ProgramHasher hasher_;
  float threshold_;
};

// --- NameVersions and MatchNameAnalysis --------------------------------------------------------

/// DemanglerUtil.demangle(program, name): the demanglers that can demangle the program, in
/// ClassSearcher's order (by class name), each with its default options and no program or address
/// in its context. The Rust and Swift demanglers aren't native yet: their programs (by source
/// language) get none from them.
class Demangler {
 public:
  explicit Demangler(Manager& manager) : m_(manager) {
    const program::Program& p = manager.program();
    const std::string format = p.option("Program Information", "Executable Format").value_or("");
    // GnuDemangler.canDemangle.
    std::string spec = p.compiler_spec_id();
    std::ranges::transform(spec, spec.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    gnu_ = format.find("Executable and Linking Format") != std::string::npos || format.find("Mach-O") != std::string::npos ||
           p.option("Program Information", "Compiler").value_or("").find("gcc") != std::string::npos || spec.find("windows") == std::string::npos;
    // MicrosoftDemangler.canDemangle.
    microsoft_ = format.find("Portable Executable (PE)") != std::string::npos || format.find("MS Common Object File Format (COFF)") != std::string::npos;
    gnu_options_.only_known_patterns = true;  // DemanglerOptions' default
    // A MicrosoftMangledContext without a program: no architecture size, nor a function there.
    ms_options_.architecture_size = 0;
    ms_options_.interpret_as_function = false;
  }

  /// NameVersions.demangle: the first demangler's object, none where each gives none or throws.
  demangle::NodePtr demangle(const std::string& mangled) {
    if (gnu_) {
      if (auto node = gnu(mangled)) return node;
    }
    if (microsoft_) {
      try {
        auto r = demangle::demangle_microsoft(mangled, ms_options_);
        if (r.node != nullptr) return r.node;
      } catch (const std::exception&) {
        // A RuntimeException: none.
      }
    }
    return nullptr;
  }

 private:
  demangle::NodePtr gnu(const std::string& mangled) {
    const std::string request = demangle::gnu_request(mangled, gnu_options_);
    if (request.empty()) return nullptr;
    if (!process_) {
      process_ = std::make_unique<demangle::GnuProcess>(m_.install(), gnu_options_);
      replacements_ = demangle::load_replacements(m_.install());
    }
    auto answers = process_->demangle({request});
    if (!answers || answers->empty() || !answers->front()) return nullptr;
    try {
      return demangle::finish_gnu(mangled, *answers->front(), gnu_options_, replacements_);
    } catch (const std::exception&) {
      return nullptr;
    }
  }

  Manager& m_;
  bool gnu_ = false, microsoft_ = false;
  demangle::GnuOptions gnu_options_;
  demangle::MicrosoftOptions ms_options_;
  std::unique_ptr<demangle::GnuProcess> process_;
  demangle::Replacements replacements_;
};

/// NameVersions.
struct NameVersions {
  std::optional<std::string> raw, similar, demangled_no_template, demangled_base, demangled_full;

  /// getBaseClass: the namespace's own name, or the whole namespace for an anonymous one.
  static std::string base_class(const demangle::Node& ns) {
    const std::string name = ns.namespace_name();
    if (name.size() > 1 && name[0] == '`' && name[1] >= '0' && name[1] <= '9') return ns.namespace_string();
    return name;
  }

  /// removeTemplateParams: the first <...> emptied, none without a whole one.
  static std::optional<std::string> remove_template(const demangle::Node& object) {
    const std::string name = object.demangled_name.value_or("");
    const std::size_t pos1 = name.find('<');
    if (pos1 == std::string::npos) return std::nullopt;
    int nesting = 1;
    std::size_t pos2 = pos1 + 1;
    for (; pos2 < name.size(); ++pos2) {
      if (name[pos2] == '<') {
        ++nesting;
      } else if (name[pos2] == '>') {
        if (--nesting == 0) break;
      }
    }
    if (nesting != 0) return std::nullopt;
    return name.substr(0, pos1 + 1) + name.substr(pos2);
  }

  /// constructBaseName.
  static std::optional<std::string> construct_base(const demangle::Node& object) {
    const std::string orig = object.name();
    const std::string name = strip_underscores(orig);
    if (object.ns != nullptr) {
      if (name.ends_with("destructor'") || name.starts_with("operator") || name.starts_with("dtor$")) return base_class(*object.ns) + "::" + orig;
      const std::string full = object.ns->namespace_string();
      if (full.starts_with("std::") && (full.starts_with("std::vector") || full.starts_with("std::list") || full.starts_with("std::map") ||
                                        full.starts_with("std::set") || full.starts_with("std::basic_string"))) {
        return full + "::" + orig;  // a common container: the whole name kept
      }
    }
    return name;
  }

  /// generate.
  static NameVersions generate(const std::optional<std::string>& raw, Demangler& demangler) {
    NameVersions out;
    out.raw = raw;
    if (!raw) return out;
    if (const demangle::NodePtr object = demangler.demangle(*raw)) {
      out.demangled_full = object->original;
      out.demangled_no_template = remove_template(*object);
      out.demangled_base = construct_base(*object);
    }
    out.similar = strip_underscores(*raw);
    return out;
  }
};

/// MatchNameAnalysis.
class NameAnalysis {
 public:
  /// analyzeNames.
  void analyze_names(const std::vector<HashMatch>& matches, Demangler& demangler) {
    versions_.clear();
    raw_.clear();
    similar_.clear();
    no_template_ = NameSet{};
    base_ = NameSet{};
    for (const HashMatch& match : matches) {
      const NameVersions v = NameVersions::generate(QueryService::name(match.function), demangler);
      if (!v.raw) continue;
      versions_[*v.raw] = v;
      raw_.insert(*v.raw);
      similar_.insert(*v.similar);
      // A container goes once a name can't be demangled or stripped.
      if (v.demangled_no_template && no_template_) {
        no_template_->insert(*v.demangled_no_template);
      } else {
        no_template_.reset();
      }
      if (v.demangled_base && base_) {
        base_->insert(*v.demangled_base);
      } else {
        base_.reset();
      }
    }
    final_ = std::vector<std::string>(raw_.begin(), raw_.end());
    if (raw_.size() == 1 || similar_.size() == 1) {
      final_ = {*raw_.begin()};  // findCommonBaseName
    } else if (raw_.size() > similar_.size()) {
      final_ = std::vector<std::string>(similar_.begin(), similar_.end());  // the same but for underscores
    }
    if (!matches.empty()) overall_ = matches.front().overall();
  }

  /// analyzeLibraries: their names, shortened until there are fewer than `limit`.
  void analyze_libraries(const std::vector<HashMatch>& matches, std::size_t limit) {
    libraries_.clear();
    for (const HashMatch& match : matches) {
      // A null library is Java's NullPointerException; it's left out.
      if (match.library) libraries_.insert(match.library->str());
      if (libraries_.size() >= limit) break;
    }
    if (libraries_.size() >= limit) {  // without the variant
      libraries_.clear();
      for (const HashMatch& match : matches) {
        if (!match.library) continue;
        libraries_.insert(match.library->family.value_or("null") + " " + match.library->version.value_or("null"));
        if (libraries_.size() >= limit) break;
      }
    }
    if (libraries_.size() >= limit) {  // the family alone
      libraries_.clear();
      for (const HashMatch& match : matches) {
        if (match.library) libraries_.insert(match.library->family.value_or("null"));
      }
    }
  }

  /// getMostOptimisticCount.
  [[nodiscard]] std::size_t most_optimistic_count() const {
    std::size_t count = std::min(raw_.size(), similar_.size());
    if (no_template_) count = std::min(count, no_template_->size());
    if (base_) count = std::min(count, base_->size());
    return count;
  }
  /// getMostOptimisticName.
  [[nodiscard]] std::optional<std::string> most_optimistic_name() const {
    if (raw_.size() == 1) return *raw_.begin();
    if (similar_.size() == 1) return *similar_.begin();
    if (no_template_ && no_template_->size() == 1) return *no_template_->begin();
    if (base_ && base_->size() == 1) return *base_->begin();
    return std::nullopt;
  }
  [[nodiscard]] float overall() const { return overall_; }
  [[nodiscard]] const std::vector<std::string>& names() const { return final_; }
  [[nodiscard]] const NameSet& libraries() const { return libraries_; }
  [[nodiscard]] const NameVersions* versions(const std::string& raw) const {
    const auto it = versions_.find(raw);
    return it == versions_.end() ? nullptr : &it->second;
  }

 private:
  std::map<std::string, NameVersions, JavaLess> versions_;
  NameSet raw_, similar_;
  std::optional<NameSet> no_template_, base_;
  std::vector<std::string> final_;
  NameSet libraries_;
  float overall_ = 0;
};

// --- ApplyFidEntriesCommand --------------------------------------------------------------------

class ApplyFidEntries {
 public:
  struct Settings {
    float multi_threshold = fid::kMultiNameScoreThreshold;
    bool always_apply = false, bookmarks = true;
  };
  ApplyFidEntries(Manager& manager, Settings settings) : m_(manager), settings_(settings), demangler_(manager) {}

  /// applyTo's loop over the results, then the conflict labels. False if canceled.
  Result<bool> apply(const std::vector<SearchResult>& results) {
    for (const SearchResult& entry : results) {
      if (m_.monitor().canceled()) return false;
      const program::Function* f = m_.model().function_at(entry.entry);
      if (f == nullptr || f->id != entry.function || f->thunked) continue;
      if (auto r = process_matches(entry, *f); !r) return std::unexpected(r.error());
    }
    if (auto r = apply_conflict_labels(); !r) return std::unexpected(r.error());
    return true;
  }

  [[nodiscard]] const AddressSet& locations() const { return affected_; }

  /// What processMatches decides for a function: whether markup goes on, the name it gives (none
  /// for conflict labels alone), its plate comment and bookmark, or why nothing's done.
  struct Decision {
    bool applies = false;
    std::optional<std::string> new_name;
    std::string plate, bookmark;
    std::vector<std::string> names;  ///< the names it chose between
    std::string why_not;
  };
  Decision decide(const SearchResult& result, const program::Function& function) {
    Decision d;
    if (result.matches.empty()) {
      d.why_not = "no match scores the threshold";
      return d;
    }
    if (!settings_.always_apply && has_user_or_imported_symbols(function.entry)) {
      d.why_not = "it has an imported or user-defined name, and Always Apply FID Labels is off";
      return d;
    }
    names_.analyze_names(result.matches, demangler_);
    d.names = names_.names();
    if (names_.most_optimistic_count() > 1 && names_.overall() < settings_.multi_threshold) {
      d.why_not = "the best matches have different names, and their score is under the Multiple Match Threshold";
      return d;
    }
    names_.analyze_libraries(result.matches, kMultipleLibraryLimit);
    std::string bookmark, plate;
    if (names_.names().size() == 1) {  // the same names but for a '_' prefix
      bookmark = "Library Function - Single Match, ";
      plate = "Library Function - Single Match";
      d.new_name = names_.names().front();
    } else {
      bookmark = "Library Function - Multiple Matches, ";
      plate = "Library Function - Multiple Matches";
      if (names_.most_optimistic_count() == 1) {
        d.new_name = names_.most_optimistic_name();
        plate += " With Same Base Name";
        bookmark += "Same ";
      } else {
        plate += " With Different Base Names";
        bookmark += "Different ";
      }
    }
    d.applies = true;
    d.plate = comment(plate);
    d.bookmark = bookmark_text(bookmark);
    return d;
  }

 private:
  /// processMatches. Whether the markup goes on is asked first, as nothing before it changes the
  /// program: the names aren't demangled for a function that keeps its own.
  Result<void> process_matches(const SearchResult& result, const program::Function& function) {
    const Decision d = decide(result, function);
    if (!d.applies) return {};
    return apply_markup(function, d.new_name, d.plate, d.bookmark);
  }

  /// listNames: up to four, then how many there are.
  std::string list_names() const {
    std::string out;
    const std::vector<std::string>& names = names_.names();
    std::size_t counter = 0;
    for (; counter < names.size();) {
      std::string display = names[counter];
      if (const NameVersions* v = names_.versions(display); v != nullptr && v->demangled_full) display = *v->demangled_full;
      out += ' ' + display + '\n';
      ++counter;
      if (counter > 3) break;
    }
    if (counter < names.size()) out += "  " + std::to_string(names.size()) + " names - too many to list\n";
    return out;
  }

  /// listLibraries.
  std::string list_libraries() const {
    std::string out = names_.libraries().size() == 1 ? "Library: " : "Libraries: ";
    if (names_.libraries().size() < kMultipleLibraryLimit) {
      bool first = true;
      for (const std::string& library : names_.libraries()) {
        if (!first) out += ", ";
        out += library;
        first = false;
      }
    } else {
      out += std::to_string(names_.libraries().size()) + " - too many to list";
    }
    return out;
  }

  /// generateComment.
  std::string comment(const std::string& header) const { return header + "\n" + list_names() + "\n" + list_libraries(); }

  /// generateBookmark: the header, a space and the first name (so two spaces after "Match,").
  std::string bookmark_text(const std::string& header) const {
    if (!settings_.bookmarks) return {};
    return header + " " + (names_.names().empty() ? std::string() : names_.names().front());
  }

  /// hasUserOrImportedSymbols: a symbol at the entry as trusted as IMPORTED.
  bool has_user_or_imported_symbols(Address entry) const {
    const auto& at = m_.model().symbols_by_address();
    const auto it = at.find(entry);
    if (it == at.end()) return false;
    // SourceType.isHigherPriorityThan's order: USER_DEFINED and IMPORTED are the two at least
    // as trusted as IMPORTED. Read from the profile, so an explanation needs no editor.
    const compat::Profile& profile = m_.program().profile();
    const auto user = compat::Profile::lookup(profile.source_types, "USER_DEFINED");
    const auto imported = compat::Profile::lookup(profile.source_types, "IMPORTED");
    return std::ranges::any_of(it->second, [&](const program::Symbol* s) { return (user && s->source == *user) || (imported && s->source == *imported); });
  }

  /// SymbolTable.getSymbols(address): its stored symbols with the primary one first, else the
  /// dynamic one there's a reference for.
  struct AtSymbol {
    std::int64_t id = 0;
    std::string name;
    bool function = false, primary = false, global = false, dynamic = false;
  };
  std::vector<AtSymbol> symbols_at(Address a) const {
    listing::ListingModel& model = m_.model();
    const program::SymbolTable& table = model.symbols();
    std::vector<AtSymbol> out;
    if (const auto it = model.symbols_by_address().find(a); it != model.symbols_by_address().end()) {
      for (const program::Symbol* s : it->second) {
        out.push_back({s->id, table.name(*s), s->type == table.function_type, table.primary(*s), table.parent_namespace(*s) == 0, false});
      }
    }
    if (out.empty()) {
      if (model.references().levels().contains(a)) out.push_back({0, model.dynamic_name(a), false, true, true, true});
      return out;
    }
    std::size_t primary = 0;
    for (std::size_t i = 1; i < out.size(); ++i) {
      if (out[i].primary) primary = i;
    }
    std::swap(out[0], out[primary]);
    return out;
  }

  /// containsPrimarySymbol: a primary function or label of that name in the global namespace.
  bool contains_primary_symbol(const std::string& name) const {
    const program::SymbolTable& table = m_.model().symbols();
    return std::ranges::any_of(table.all(), [&](const program::Symbol& s) {
      return (s.type == table.function_type || s.type == table.label_type) && s.parent == 0 && s.stored_name == name && table.primary(s);
    });
  }

  /// nameExistsSomewhereElse.
  bool name_exists_somewhere_else(const std::string& name) const {
    if (multi_match_names_.contains(name)) return false;  // part of a multiple match: not a definite label
    return contains_primary_symbol(name) || contains_primary_symbol("_" + name) || contains_primary_symbol("__" + name);
  }

  /// applyMarkup, all of a function's changes one step.
  Result<void> apply_markup(const program::Function& function, const std::optional<std::string>& new_name, const std::string& plate,
                            const std::string& bookmark) {
    edit::Editor& ed = m_.editor();
    const Address entry = function.entry;
    // What's read is read before the step changes anything.
    struct Delete {
      Address at;
      std::optional<AtSymbol> symbol;  ///< none: only the conflict bookmark goes
      bool bookmark = false;
    };
    std::vector<Delete> deletes;
    std::vector<std::string> labels;
    bool conflict = false;
    if (new_name) {
      // removeConflictSymbols: the name goes from the functions it was one of several names for.
      if (const auto list = multi_match_names_.find(*new_name); list != multi_match_names_.end()) {
        for (const Address& at : list->second) {
          const std::vector<AtSymbol> here = symbols_at(at);
          std::size_t left = here.size();
          Delete d{at, std::nullopt, false};
          if (left > 1) {
            for (const AtSymbol& s : here) {
              if (s.name == *new_name) {
                d.symbol = s;
                --left;
                break;
              }
            }
          }
          d.bookmark = left <= 1;  // one symbol left: no conflict
          deletes.push_back(d);
        }
      }
      labels.push_back(*new_name);
    } else {
      // addFunctionLabelMultipleMatches: the names nothing else has yet, as a HashSet gives them.
      const bool preexisting = function.symbol != nullptr && function.symbol->source != m_.model().symbols().default_source;
      std::vector<std::string> unused;
      for (const std::string& name : names_.names()) {
        if (name_exists_somewhere_else(name) || std::ranges::find(unused, name) != unused.end()) continue;
        unused.push_back(name);
        if (unused.size() > kMultipleMatchLimit) break;
      }
      std::vector<std::int32_t> hashes;
      for (const std::string& name : unused) hashes.push_back(java_char::string_hash(name));
      for (const std::size_t i : program::java_hash_set_order(hashes)) labels.push_back(unused[i]);
      for (const std::string& name : labels) multi_match_names_[name].push_back(entry);
      if (labels.size() > 1) {
        if (!preexisting) conflict_functions_.push_back(entry);
        conflict = settings_.bookmarks;
      }
    }
    return m_.step(kName, [&]() -> Result<void> {
      for (const Delete& d : deletes) {
        if (d.symbol) {
          // Symbol.delete: a function's symbol takes its function with it, and leaves a label.
          auto gone = d.symbol->function ? ed.remove_function(d.at) : ed.remove_symbol(d.symbol->id);
          if (!gone) return std::unexpected(gone.error());
        }
        if (d.bookmark) {
          if (auto r = ed.remove_bookmark(d.at, "Analysis", kConflictBookmarkCategory); !r) return std::unexpected(r.error());
        }
      }
      for (const std::string& name : labels) {
        // addSymbolToFunction: an InvalidInputException is Msg.warn's, and the name is left off.
        auto made = ed.create_label(entry, name, 0, ed.analysis_source());
        if (!made) {
          if (made.error().code != Errc::InvalidArgument) return std::unexpected(made.error());
          continue;
        }
        affected_.add(entry);
      }
      if (conflict) {
        if (auto r = ed.set_bookmark(entry, "Analysis", kConflictBookmarkCategory, "Multiple likely matching functions"); !r) return r;
      }
      if (!plate.empty()) {
        if (auto r = ed.set_comment(entry, edit::CommentKind::Plate, plate); !r) return r;
      }
      if (!bookmark.empty()) {
        if (auto r = ed.set_bookmark(entry, "Analysis", kBookmarkCategory, bookmark); !r) return r;
      }
      return {};
    });
  }

  /// applyConflictLabels: FID_conflict: before the primary name of each function with several.
  Result<void> apply_conflict_labels() {
    edit::Editor& ed = m_.editor();
    for (const Address& at : conflict_functions_) {
      const std::vector<AtSymbol> here = symbols_at(at);
      if (here.size() <= 1) continue;  // only where there's more than one symbol
      const auto primary = std::ranges::find_if(here, [](const AtSymbol& s) { return s.primary; });
      if (primary == here.end() || !primary->global) continue;
      std::string base = primary->name;
      if (base.starts_with(kFidConflict)) continue;  // done before
      if (const demangle::NodePtr object = demangler_.demangle(base)) base = object->name();
      base = kFidConflict + base;
      auto r = m_.step(kName, [&]() -> Result<void> {
        auto made = ed.create_label(at, base, 0, ed.analysis_source());
        if (!made) {
          // Msg.warn: "Invalid symbol name".
          if (made.error().code == Errc::InvalidArgument) return {};
          return std::unexpected(made.error());
        }
        // SetLabelPrimaryCmd's failures are its status message.
        if (auto p = ed.set_label_primary(*made); !p && p.error().code != Errc::NotFound && p.error().code != Errc::InvalidArgument) return p;
        return {};
      });
      if (!r) return r;
    }
    return {};
  }

  Manager& m_;
  Settings settings_;
  Demangler demangler_;
  NameAnalysis names_;
  AddressSet affected_;
  std::map<std::string, std::vector<Address>> multi_match_names_;  // a TreeMap
  std::vector<Address> conflict_functions_;
};

// --- FidAnalyzer -------------------------------------------------------------------------------

class FidAnalyzer final : public Analyzer {
 public:
  FidAnalyzer() : Analyzer(kName, "Finds known functions by hashing.", AnalyzerType::Byte) {
    // A byte analyzer so as not to run all the time, as soon as most function bodies are found.
    set_one_time();
    set_priority(priority::kFunctionId - 1);  // FUNCTION_ID_ANALYSIS.before()
    // Loading the databases is slow: Java says yes to every program and asks them in added().
    set_default_enabled(true);
    add_option({kScoreOption, 14.6,
                "The minimum score that a potential match must meet to be labeled by the analyzer. Score corresponds roughly to the number of "
                "instructions in the function.",
                {}, {}, false, true});
    add_option({kMultiMatchOption, 30.0,
                "If there are multiple conflicting matches for a function, its score must exceed this secondary threshold in order to be "
                "labeled by the analyzer",
                {}, {}, false, true});
    add_option({kAlwaysApplyOption, false,
                "Enable this option to always apply FID labels at functions regardless of existing labels at that function. When enabled, FID "
                "labels will always be added. When disabled, FID labels will not be applied at functions where  there already exists a label "
                "with type IMPORTED or USER_DEFINED."});
    add_option({kBookmarksOption, true,
                "If checked, an analysis bookmark will be created for each function which was matched against one or more known library "
                "functions."});
    add_option({kIgnoreFiltersOption, false,
                "If checked, the analyzer will try to apply labels from any FID file even if the targeted compilers and source languages "
                "don't match the program.  Only the FID file's language ID must match"});
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    const program::Program& p = manager.program();
    const bool ignore_filters = option_bool(kIgnoreFiltersOption);
    const FidFiles files(manager);
    const fid::ProgramId id = program_id(p, ignore_filters);
    // Msg.debug: "No FID Libraries apply for language …".
    if (!files.can_query(id)) return false;
    if (!full_executable(p, set)) return true;
    // ApplyFidEntriesCommand.applyTo.
    const QueryService service(files.query(id));
    std::vector<SearchResult> results;
    manager.monitor().set_message("FID Analysis");
    Seeker seeker(manager, service, static_cast<float>(std::get<double>(option_value(kScoreOption))));
    ApplyFidEntries::Settings settings;
    settings.multi_threshold = static_cast<float>(std::get<double>(option_value(kMultiMatchOption)));
    settings.always_apply = option_bool(kAlwaysApplyOption);
    settings.bookmarks = option_bool(kBookmarksOption);
    ApplyFidEntries cmd(manager, settings);
    if (seeker.search(results)) {
      auto applied = cmd.apply(results);
      if (!applied) return std::unexpected(applied.error());
    }
    // A name can change what a function is (a system library's, say).
    manager.function_modifier_changed(cmd.locations());
    return true;
  }

 private:
  /// isFullExecutable: the set holds the executable blocks, or without any, the loaded and
  /// initialized memory.
  static bool full_executable(const program::Program& p, const AddressSet& set) {
    AddressSet execute;
    for (const program::MemoryBlock& b : p.blocks()) {
      if ((b.flags & program::MemoryBlock::Execute) != 0 && b.length > 0) execute.add(b.start, b.end());
    }
    AddressSet left = execute.empty() ? p.loaded_and_initialized() : execute;
    left.remove(set);
    return left.empty();
  }
};

}  // namespace

void add_function_id_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<FidAnalyzer>()); }

std::vector<FidFileInfo> fid_files(const std::filesystem::path& install, const std::vector<std::string>& added, const std::vector<std::string>& inactive) {
  const FidFiles files(install, added, inactive);
  std::vector<FidFileInfo> out;
  for (const FidFile& f : files.files()) {
    FidFileInfo info;
    info.file = f.file;
    info.installed = f.installed;
    info.active = f.active;
    if (auto libraries = f.db->libraries()) info.libraries = std::move(*libraries);
    out.push_back(std::move(info));
  }
  for (const auto& [file, error] : files.failed()) {
    FidFileInfo info;
    info.file = file;
    info.active = false;
    info.error = error;
    out.push_back(std::move(info));
  }
  return out;
}

std::string fid_setting_path(const std::string& file, const std::filesystem::path& install) {
  // Path.getPathAsString: the application root as $GHIDRA_HOME, the home directory as $USER_HOME.
  const std::string root = java_file_path((install / "Ghidra").string());
  const std::string path = java_file_path(file);
  if (path == root || path.starts_with(root + "/")) return "$GHIDRA_HOME" + path.substr(root.size());
  if (const char* home = std::getenv("HOME"); home != nullptr && *home != '\0') {
    const std::string h = java_file_path(home);
    if (path == h || path.starts_with(h + "/")) return "$USER_HOME" + path.substr(h.size());
  }
  return path;
}

Result<FidExplanation> explain_function_id(Manager& manager, const program::Function& function) {
  const program::Program& p = manager.program();
  // The analyzer's options as the program stores them, else their defaults.
  const auto number = [&](const char* name, double fallback) {
    const auto v = p.option("Analyzers", std::string(kName) + "." + name);
    return v ? std::strtod(v->c_str(), nullptr) : fallback;
  };
  const auto flag = [&](const char* name, bool fallback) {
    const auto v = p.option("Analyzers", std::string(kName) + "." + name);
    return v ? *v == "true" : fallback;
  };
  FidExplanation out;
  out.threshold = static_cast<float>(number(kScoreOption, 14.6));
  out.multi_threshold = static_cast<float>(number(kMultiMatchOption, 30.0));
  const FidFiles files(manager);
  const fid::ProgramId id = program_id(p, flag(kIgnoreFiltersOption, false));
  if (!files.can_query(id)) {
    out.problem = "no active Function ID database is for this program's language, compiler spec and source languages";
    return out;
  }
  const QueryService service(files.query(id));
  Seeker seeker(manager, service, out.threshold);
  const std::optional<HashFamily> family = seeker.family(function);
  if (!family) {
    FidHasher hasher(manager);
    bool unreadable = false;
    (void)hasher.hash(function, &unreadable);
    out.problem = unreadable ? "a byte of its body can't be read" : "its body is too short to hash (fewer than " + std::to_string(fid::kShortHashCodeUnitLength) +
                                                                       " instructions, the x86 padding left out)";
    return out;
  }
  out.hash = family->hash;
  out.children = family->children.size();
  out.parents = family->parents.size();
  std::vector<Seeker::Judged> judged = seeker.judge(*family);
  std::ranges::stable_sort(judged, [](const Seeker::Judged& a, const Seeker::Judged& b) { return a.primary + a.child + a.parent > b.primary + b.child + b.parent; });
  // FidProgramSeeker.processMatches: those as good as the best.
  SearchResult result{function.entry, function.id, {}};
  float best = -1;
  for (const Seeker::Judged& j : judged) {
    if (j.dropped) continue;
    if (best < 0) best = j.primary + j.child + j.parent;
    if (j.primary + j.child + j.parent < best) break;
    result.matches.push_back(HashMatch{j.function, j.primary, j.child, j.parent, service.library_for(j.function)});
  }
  for (const Seeker::Judged& j : judged) {
    FidExplanation::Candidate c;
    c.record = j.function.record;
    c.name = QueryService::name(j.function).value_or("");
    if (auto path = j.function.db->string(j.function.record.domain_path_id); path && *path) c.domain_path = **path;
    if (const auto library = service.library_for(j.function)) c.library = library->str();
    c.specific = j.specific;
    c.function_score = j.primary;
    c.child_score = j.child;
    c.parent_score = j.parent;
    if (j.dropped) {
      c.verdict = *j.dropped;
    } else if (c.overall() < best) {
      c.verdict = "outscored";
    } else {
      c.verdict = "a best match";
    }
    out.candidates.push_back(std::move(c));
  }
  ApplyFidEntries::Settings settings;
  settings.multi_threshold = out.multi_threshold;
  settings.always_apply = flag(kAlwaysApplyOption, false);
  ApplyFidEntries apply(manager, settings);
  const ApplyFidEntries::Decision d = apply.decide(result, function);
  out.names = d.names;
  if (!d.applies) {
    out.outcome = "Nothing applied: " + d.why_not + ".";
  } else if (d.new_name) {
    out.outcome = "Named " + *d.new_name + (d.names.size() > 1 ? ", the base name the best matches share." : ".");
  } else {
    out.outcome = "Not named: the best matches have different names, each kept as a conflict label (" + std::string(kFidConflict) + ").";
  }
  return out;
}

}  // namespace geryon::analysis
