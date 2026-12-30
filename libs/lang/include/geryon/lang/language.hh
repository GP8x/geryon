#pragma once

#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::lang {

struct CompilerSpecRef {
  std::string id;    ///< e.g. "gcc"
  std::string name;  ///< e.g. "gcc"
  std::filesystem::path spec_file;
};

/// One <language> entry from a processor module's .ldefs file.
struct LanguageDescription {
  std::string id;  ///< e.g. "x86:LE:64:default"
  std::string processor;
  std::string endian;  ///< "little" or "big"
  std::string instruction_endian;  ///< the same, for instructions (instructionEndian)
  int size = 0;
  std::string variant;
  std::string version;
  std::string description;
  bool deprecated = false;
  std::filesystem::path sla_file;        ///< absolute
  std::filesystem::path processor_spec;  ///< absolute .pspec
  std::filesystem::path ldefs_file;
  /// The processor manual's index (manualindexfile, "../manuals/x86.idx"), absolute; empty for none.
  std::filesystem::path manual_index;
  /// Its place in SleighLanguageProvider's load order: .ldefs files by module, then as each lists
  /// its languages.
  std::size_t load_order = 0;
  std::vector<CompilerSpecRef> compiler_specs;
  /// <truncate_space space= size=/>: spaces Ghidra shortens to `size` bytes (32-bit ABIs of
  /// 64-bit processors, e.g. AARCH64 ILP32, MIPS N32).
  std::map<std::string, int> truncated_spaces;
  /// <external_name tool= name=/>: each tool's names for it, in order (getExternalNames), such
  /// as the DWARF register mapping file's ("DWARF.register.mapping.file").
  std::map<std::string, std::vector<std::string>> external_names;
};

struct LanguageProblem {
  std::filesystem::path file;
  std::string message;
};

/// A language's version as Ghidra numbers it: major (translations between them) and minor (the
/// same registers and spaces, instructions disassembled again).
struct LanguageVersion {
  int major = 1;
  int minor = 0;
  friend bool operator==(const LanguageVersion&, const LanguageVersion&) = default;
};

/// ProgramDB.initializeProgramInfo's reading of a stored "Language Version": "major.minor", 1.0
/// where it's missing, each part left at its default where it doesn't parse.
[[nodiscard]] LanguageVersion stored_language_version(std::string_view text);
/// SleighLanguageProvider's reading of a language's version attribute ("major[.minor]").
[[nodiscard]] std::optional<LanguageVersion> language_version(std::string_view text);

/// An earlier version of a language, kept so programs saved with it can be upgraded (a `.lang`
/// file, OldLanguageFactory).
struct OldLanguage {
  std::string id;
  int version = 0;  ///< its major version
  std::filesystem::path file;
};

/// A `.trans` file (SimpleLanguageTranslator): from one language's major version to another's.
struct LanguageTranslation {
  std::string from_id;
  int from_version = 0;
  std::string to_id;
  int to_version = 0;
  std::filesystem::path file;
};

class LanguageRegistry {
 public:
  /// Scans <processors_dir>/*/data/languages/**/*.ldefs. Malformed files are recorded in
  /// problems() rather than failing the scan.
  [[nodiscard]] static Result<LanguageRegistry> scan(const std::filesystem::path& processors_dir);

  [[nodiscard]] const std::vector<LanguageDescription>& all() const { return languages_; }
  /// Every language in the order Ghidra's language service lists them (its load order), as
  /// loaders offering every language do.
  [[nodiscard]] std::vector<const LanguageDescription*> in_load_order() const;
  [[nodiscard]] const LanguageDescription* find(std::string_view id) const;
  [[nodiscard]] const std::vector<LanguageProblem>& problems() const { return problems_; }
  /// The `.lang` files under the modules' data/languages, except a version the language itself
  /// has reached (OldLanguageFactory ignores those).
  [[nodiscard]] const std::vector<OldLanguage>& old_languages() const { return old_; }
  /// The `.trans` files under the modules' data/languages.
  [[nodiscard]] const std::vector<LanguageTranslation>& translations() const { return translations_; }

 private:
  std::vector<LanguageDescription> languages_;  // sorted by id
  std::vector<LanguageProblem> problems_;
  std::vector<OldLanguage> old_;
  std::vector<LanguageTranslation> translations_;
};

/// What Ghidra does with a program saved with `stored` of language `id` (ProgramDB's open:
/// LanguageVersionException.check, and checkForLanguageChange for a language no longer installed).
struct LanguageVersionCheck {
  enum class Verdict {
    Current,  ///< the installed version, or a stored minor version below zero (ignored)
    Upgrade,  ///< Ghidra upgrades it as it opens it: disassembled again, or translated
    Refused,  ///< Ghidra won't open it: a newer version, or no way to translate it
  };
  Verdict verdict = Verdict::Current;
  /// Why, in Geryon's words, for Upgrade and Refused.
  std::string reason;
  /// A language no longer installed that a translation takes elsewhere: the language it becomes.
  std::string becomes;
};
/// `release` names the Ghidra in the reason ("Ghidra 12.2").
[[nodiscard]] LanguageVersionCheck check_language_version(const LanguageRegistry& languages, std::string_view id, std::string_view stored,
                                                          std::string_view release);

/// One <constraint> of a loader opinion file (QueryOpinionServiceHandler), with what it
/// inherits from the constraints around it.
struct Opinion {
  std::optional<std::string> loader, primary, secondary;
  std::optional<std::string> processor, endian, variant, compiler_spec;
  std::optional<int> size;
};

/// Every opinion of every .opinion file in the install's modules (Ghidra/<group>/<module>/
/// data/languages), in file and document order.
[[nodiscard]] Result<std::vector<Opinion>> read_opinions(const std::filesystem::path& ghidra_dir);

/// A language and compiler spec a loader may use; preferred when an opinion named the spec.
struct OpinionResult {
  std::string language;
  std::string compiler_spec;
  bool preferred = false;
  friend auto operator<=>(const OpinionResult&, const OpinionResult&) = default;
};

/// QueryOpinionService: opinions keyed by loader, primary and secondary key.
class OpinionService {
 public:
  using Key = std::optional<std::string>;  ///< none: an opinion that leaves it unset
  /// A HashSet<QueryResult>: a result a language and compiler spec, as they came.
  using Results = std::vector<OpinionResult>;
  /// A HashMap's entries, as their keys came.
  template <typename V>
  using Keyed = std::vector<std::pair<Key, V>>;
  [[nodiscard]] static OpinionService build(const std::vector<Opinion>& opinions, const LanguageRegistry& languages);

  /// QueryOpinionService.query: the primary key exactly or as one of a comma list, then the
  /// secondary exactly, by hex or binary (wildcard) mask, or the opinions without one; in the
  /// order Java's maps and sets iterate in, which is the order loaders offer their specs in.
  [[nodiscard]] std::vector<OpinionResult> query(std::string_view loader, std::string_view primary,
                                                 std::string_view secondary) const;
  [[nodiscard]] const std::map<Key, Keyed<Keyed<Results>>>& database() const { return db_; }

 private:
  std::map<Key, Keyed<Keyed<Results>>> db_;
};

/// A processor manual's page for a mnemonic (SleighLanguage.getManualEntry): the PDF (in the
/// index's folder; it may not be there, as the install ships none), its description, and the page
/// (empty for the manual's start, where no mnemonic matched).
struct ManualPage {
  std::filesystem::path pdf;
  std::string description, page;
};
/// The index's entry for `mnemonic`: the longest one it starts with, case aside; else the first
/// manual's start. Lines: "# comment", "<include.idx", "@file.pdf [description]", "MNEMONIC, page".
/// None for an index that can't be read or names no manual.
[[nodiscard]] std::optional<ManualPage> manual_page(const std::filesystem::path& index, std::string_view mnemonic);

}  // namespace geryon::lang
