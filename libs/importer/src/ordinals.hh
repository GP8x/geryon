#pragma once

// PE ordinal lookup's library symbol tables (LibraryLookupTable, LibrarySymbolTable,
// LibraryExportedSymbol and LibraryHints): a DLL's exports by ordinal and name, read from
// an .exports or .ord file, or made from the DLL as loaded and written to an .exports file.
// Ghidra's shipped files, its user ones and Geryon's own are read; new ones go where the
// import.exports_files setting says.

#include <deque>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/loaders/loader.hh"

namespace geryon::importer::ordinals {

/// The symbols directories, each with win16, win32 and win64 below.
struct Dirs {
  std::filesystem::path shipped;      ///< Ghidra's Features/Base/data/symbols
  std::filesystem::path ghidra_user;  ///< Ghidra's user settings' symbols
  std::filesystem::path own;          ///< Geryon's data directory's symbols
  bool write_ghidra = false;          ///< new files go in Ghidra's user directory
};

/// LibraryExportedSymbol.
struct Export {
  int ordinal = -1;
  std::optional<std::string> name;
  std::optional<std::string> forward_library, forward_symbol;
  int purge = -1;
  bool no_return = false;
  std::optional<std::string> comment;
};

/// LibrarySymbolTable.
class Table {
 public:
  /// An empty one, as an .ord file starts: version "unknown", a purge of 0 assumed for 64-bit.
  Table(std::string name, int size);
  /// From an .exports file; an IoError-like failure for one Java's read throws on.
  [[nodiscard]] static Result<Table> read(const std::filesystem::path& file, int size);

  /// applyOrdinalFile: names by ordinal from the .ord file's columns, the missing ones added if
  /// asked.
  void apply_ordinal_file(const std::filesystem::path& file, bool add_missing);
  /// An export the table lists (exportList), a forward's library noted.
  void add(Export e);

  [[nodiscard]] Export* by_ordinal(int ordinal);
  /// exportList: its exports in the order they were listed.
  [[nodiscard]] std::vector<Export*> listed();
  [[nodiscard]] Export* by_name(const std::string& name);
  /// getCacheKey.
  [[nodiscard]] std::string cache_key() const;
  /// write: the LIBRARY element, its EXPORTs in order.
  [[nodiscard]] Result<void> write(const std::filesystem::path& out, const std::filesystem::path& input, const std::string& version) const;

  std::string name;
  int size = 0;
  std::string version = "unknown";
  int temp_purge = -1;
  std::set<std::string> forwards;

 private:
  std::deque<Export> all_;
  std::vector<std::size_t> exports_;            ///< exportList
  std::map<int, std::size_t> by_ordinal_;       ///< ordMap
  std::map<std::string, std::size_t> by_name_;  ///< symMap
};

/// LibraryHints: COMMENT and NO_RETURN attributes by ordinal and name.
class Hints {
 public:
  /// getAttributeHint: the ordinal's, else the name's.
  [[nodiscard]] std::optional<std::string> attribute(int ordinal, const std::string& name, std::string_view attribute) const;

 private:
  friend class Lookup;
  std::map<int, std::vector<std::pair<std::string, std::string>>> by_ordinal_;
  std::map<std::string, std::vector<std::pair<std::string, std::string>>> by_name_;
};

/// Integer.parseInt's NumberFormatException out of an .exports file's read: a RuntimeException,
/// which nothing between it and the import catches.
struct NumberFormatError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

/// LibraryLookupTable, for one import; its table cache and the files it deletes are the
/// process's, as Java's are static.
class Lookup {
 public:
  explicit Lookup(Dirs dirs) : dirs_(std::move(dirs)) {}

  /// getExistingExtensionedFile: the name, or it without its extension, lower case, in the user
  /// directories, then the shipped one.
  [[nodiscard]] std::optional<std::filesystem::path> existing(std::string_view dll, std::string_view extension, int size) const;
  /// getSymbolTable: cached (the process's ten last used, as cacheMap's FixedSizeHashMap keeps
  /// them), else from an .exports file, else an .ord file. What it gives lasts as long as the
  /// Lookup, whatever the cache lets go meanwhile.
  Table* table(std::string_view dll, int size, loaders::MessageLog* log);
  /// hasFileAndPathAndTimeStampMatch: whether the .exports file found for a library's file name
  /// was made of that file, its PATH the file's and its DATE the file's time in seconds. A DATE
  /// written in another time zone isn't taken for the same time.
  [[nodiscard]] bool exact_match(const std::filesystem::path& library_file, int size) const;
  /// LibraryHints.getLibraryHints.
  [[nodiscard]] Hints hints(std::string_view library, int size) const;
  /// createFile for a table made of a loaded library, as processLibrary asks for it (overwrite):
  /// written where new files go; kept only if `keep` (not a PE, or Microsoft's), else gone at
  /// cleanup.
  Result<std::filesystem::path> create(Table table, std::string_view program_name, int size, bool keep, const std::filesystem::path& executable,
                                       const std::string& version);
  /// LibraryExportedSymbol.getPurge and hasNoReturn: a forward's from its library's table.
  int purge(Export& e, int size);
  bool no_return(Export& e, int size);
  /// LibraryLookupTable.cleanup, as every ordinal-support loader's postLoadCleanup runs it: every
  /// file queued in the process goes, a failed load's that never reached its cleanup with them.
  static void cleanup();

 private:
  [[nodiscard]] std::vector<std::filesystem::path> user_dirs(int size) const;
  void resolve_forward(Export& e, int size);

  Dirs dirs_;
  std::vector<std::shared_ptr<Table>> held_;  ///< the tables this import has been given
};

/// getMemorySizePath.
[[nodiscard]] std::string size_dir(int size);
/// SymbolUtilities.getOrdinalValue: N of "Ordinal_N", else -1.
[[nodiscard]] int ordinal_value(std::string_view name);

}  // namespace geryon::importer::ordinals
