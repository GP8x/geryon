#pragma once

// Function ID beyond the analyzer: FidService's hasher for one program, and
// FidServiceLibraryIngest, which populates a database's new library from programs.
//
// The ingest is Java's, but for one thing: within a program, Java takes the functions in a
// HashMap's order, by identity hash codes that change from run to run, so which of two duplicate
// functions keeps its record (its entry point) isn't the same twice. Here the first by address
// keeps it, every time.

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/formats/fid/fid.hh"

namespace geryon::formats::fid {
class Writer;
}
namespace geryon::program {
struct Function;
class Program;
}  // namespace geryon::program

namespace geryon::analysis {

class Manager;

/// FidService.getHasher: MessageDigestFidHasher over a program's functions (the x86 skipper for
/// x86), with FIDFixedSizeMRUCachingFactory's cache.
class FidHasher {
 public:
  explicit FidHasher(Manager& manager);
  ~FidHasher();
  FidHasher(const FidHasher&) = delete;
  FidHasher& operator=(const FidHasher&) = delete;

  /// FidHasherFactory.get: none where the function is too short to hash, or a byte of it can't be
  /// read (Java's MemoryAccessException), which `unreadable` tells apart.
  [[nodiscard]] std::optional<formats::fid::HashQuad> hash(const program::Function& f, bool* unreadable = nullptr);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

/// FidPopulateResult.Disposition, in its order.
enum class FidDisposition : std::uint8_t {
  Included,
  IsThunk,
  FailedFunctionFilter,
  FailsMinimumShorthashLength,
  NoDefinedSymbol,
  MemoryAccessException,
  DuplicateInfo,
};
inline constexpr std::size_t kFidDispositions = 7;
/// The Java name: "INCLUDED", "IS_THUNK" …
[[nodiscard]] std::string_view fid_disposition_name(FidDisposition d);

/// What PopulateFidDialog asks for: the library's names and the programs it takes (a FidFilter of
/// one language, its compiler specs and source languages; blank for any).
struct FidLibrary {
  std::string family, version, variant;
  std::string language_id;
  std::string compiler_specs;    ///< separated by spaces or commas
  std::string source_languages;  ///< the same
  /// Application.getApplicationVersion, as the library records it.
  std::string ghidra_version;
};

/// FidPopulateResult.
struct FidPopulateResult {
  /// None when no program passed the filter: nothing was written.
  std::optional<formats::fid::LibraryRecord> library;
  std::array<int, kFidDispositions> counts{};
  /// The extreme failures (no symbol, memory), in the order met.
  struct Location {
    std::string domain_path;
    std::string name;
    std::uint64_t entry = 0;
    FidDisposition disposition = FidDisposition::NoDefinedSymbol;
  };
  std::vector<Location> failures;
  /// Callees no record could be found for by name.
  std::vector<std::string> unresolved;
  /// addChildReferences(500): the most called names, most first, then by name; very common ones
  /// (from the common symbols) aren't relations.
  struct Called {
    std::string name;
    int count = 0;
    bool very_common = false;
  };
  std::vector<Called> most_called;
  int programs = 0;           ///< populated from
  int programs_filtered = 0;  ///< not of the library's language, specs or sources

  [[nodiscard]] int count(FidDisposition d) const { return counts[static_cast<std::size_t>(d)]; }
  [[nodiscard]] int attempted() const;
};

/// FidServiceLibraryIngest: programs added one at a time, each read whole and let go, so a
/// static library of thousands of objects needn't be held at once.
class FidIngest {
 public:
  /// `link` are the libraries named relations may resolve into after this one (Ghidra's "base
  /// library"); `common_symbols` are markCommonChildReferences'. Refused without a family,
  /// version, variant or language (IngestTask.checkArgumentValidity).
  [[nodiscard]] static Result<std::unique_ptr<FidIngest>> create(formats::fid::Writer& db, FidLibrary library,
                                                                 std::vector<formats::fid::LibraryRecord> link,
                                                                 const std::vector<std::string>& common_symbols);
  ~FidIngest();
  FidIngest(const FidIngest&) = delete;
  FidIngest& operator=(const FidIngest&) = delete;

  /// programFilter.test.
  [[nodiscard]] bool accepts(const program::Program& p) const;
  /// The same for a program yet to be made, of this language and compiler spec, its source
  /// languages unknown: false only where the program would be refused.
  [[nodiscard]] bool may_accept(const std::string& language, const std::string& compiler_spec) const;
  /// A program the filter refused before it was made, counted as add_program counts one.
  void count_filtered();
  /// populateLibraryFromProgram for a program at `domain_path` (DomainFile.getPathname); a
  /// program the filter refuses is counted and left. The first program accepted makes the
  /// library. `canceled` is asked between functions.
  [[nodiscard]] Result<void> add_program(Manager& manager, const std::string& domain_path, const std::function<bool()>& canceled = {});
  /// resolveNamedRelations and the called-names histogram. Once.
  [[nodiscard]] Result<FidPopulateResult> finish(const std::function<bool()>& canceled = {});

 private:
  FidIngest();
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

/// A database FidFileManager knows, as the settings make it (analysis.function_id.added and
/// .inactive): the install's, then those added that open, then those that don't.
struct FidFileInfo {
  std::string file;
  bool installed = false;
  bool active = true;
  std::string error;  ///< why it doesn't open
  std::vector<formats::fid::LibraryRecord> libraries;
};
[[nodiscard]] std::vector<FidFileInfo> fid_files(const std::filesystem::path& install, const std::vector<std::string>& added,
                                                 const std::vector<std::string>& inactive);
/// A file as the settings hold it (Path.getPathAsString): under the install's Ghidra directory
/// "$GHIDRA_HOME/…", under the home directory "$USER_HOME/…".
[[nodiscard]] std::string fid_setting_path(const std::string& file, const std::filesystem::path& install);

/// Explain Function ID: what the Function ID analyzer makes of one function with the
/// active databases and the program's analyzer options, and why: its hash, every record of its
/// full hash with its scores and verdict, and what would be applied.
struct FidExplanation {
  std::optional<formats::fid::HashQuad> hash;
  std::string problem;  ///< why there's nothing to explain
  std::size_t children = 0, parents = 0;  ///< its callees' and callers' distinct hashes
  float threshold = 0, multi_threshold = 0;
  struct Candidate {
    std::string library;  ///< "family version variant"
    std::string name, domain_path;
    formats::fid::FunctionRecord record;
    bool specific = false;  ///< its specific hash is the function's
    float function_score = 0, child_score = 0, parent_score = 0;
    std::string verdict;  ///< "a best match", "outscored", or why scoreMatch drops it
    [[nodiscard]] float overall() const { return function_score + child_score + parent_score; }
  };
  std::vector<Candidate> candidates;  ///< best first
  std::vector<std::string> names;     ///< the names the best matches come to
  std::string outcome;
};
[[nodiscard]] Result<FidExplanation> explain_function_id(Manager& manager, const program::Function& function);

/// FidFilter(langID, compilerSpecs, sourceLanguages)'s getCompilerSpecString and
/// getSourceLanguageString: the names split at spaces and commas, sorted, once each, joined with
/// commas.
[[nodiscard]] std::string fid_id_list(std::string_view names);

}  // namespace geryon::analysis
