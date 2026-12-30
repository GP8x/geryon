#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/compat/compat.hh"
#include "geryon/lang/language.hh"
#include "geryon/loaders/bytes.hh"
#include "geryon/loaders/language.hh"

namespace geryon::loaders {

/// LoaderTier, in Ghidra's order: the first tiers are tried first.
enum class Tier { SpecializedTarget, GenericTarget, AmbiguousTarget, Untargeted };

/// A language and compiler spec a loader can load a file with (LoadSpec). One without a language
/// needs the user to choose; one an opinion named is preferred.
struct LoadSpec {
  std::string loader;
  std::uint64_t image_base = 0;
  std::string language;
  std::string compiler_spec;
  bool preferred = false;
  bool requires_language = true;  ///< LoadSpec.requiresLanguageCompilerSpec

  [[nodiscard]] bool complete() const { return !requires_language || (!language.empty() && !compiler_spec.empty()); }
  friend bool operator==(const LoadSpec&, const LoadSpec&) = default;
};

/// An address a loader option holds, by the name of its space.
struct AddressValue {
  std::string space;
  std::uint64_t offset = 0;
  friend bool operator==(const AddressValue&, const AddressValue&) = default;
};

/// A loader option (Option): what the import dialog shows, and what analyzeHeadless's
/// `-loader-<arg>` sets.
struct Option {
  /// DomainFolder: a project folder's path (DomainFolderOption), chosen from the project's tree.
  /// Choices: none, some or all of `choices`, as their names joined by '|' (Geryon's; a dump's
  /// modules to mark up).
  enum class Kind { Boolean, String, Integer, HexLong, Address, AddressSpace, DomainFolder, Choices };
  using Value = std::variant<bool, std::string, std::int64_t, std::optional<AddressValue>>;
  std::string name;
  Kind kind = Kind::Boolean;
  Value value;
  std::string argument;  ///< "-loader-baseAddr" …; empty if the command line can't set it
  std::string group;
  std::string description;
  bool hidden = false;
  /// Where the import dialog remembers its value between imports: the project's saved state of
  /// that key ("LOADER_OPTIONS"), by the option's name; empty for none.
  std::string state_key;
  /// What a Choices option chooses from.
  std::vector<std::string> choices;

  [[nodiscard]] static Option boolean(std::string name, bool value, std::string argument = {}, std::string description = {});
  [[nodiscard]] static Option string(std::string name, std::string value, std::string argument = {}, std::string description = {});
  [[nodiscard]] static Option integer(std::string name, std::int64_t value, std::string argument = {}, std::string description = {});
  [[nodiscard]] static Option hex_long(std::string name, std::int64_t value, std::string argument = {}, std::string description = {});
  [[nodiscard]] static Option address(std::string name, std::optional<AddressValue> value, std::string argument = {},
                                      std::string description = {});
  [[nodiscard]] static Option address_space(std::string name, std::string space, std::string argument = {}, std::string description = {});
  [[nodiscard]] static Option domain_folder(std::string name, std::string path, std::string argument = {}, std::string description = {});
  [[nodiscard]] static Option choice_list(std::string name, std::vector<std::string> choices, std::string argument = {}, std::string description = {});

  [[nodiscard]] bool as_bool() const;
  [[nodiscard]] const std::string& as_string() const;
  [[nodiscard]] std::int64_t as_long() const;
  [[nodiscard]] std::optional<AddressValue> as_address() const;
  /// Option.parseAndSetValueByType: false if `text` doesn't read as this option's kind. Addresses
  /// read as AddressFactory.getAddress does, in `language`'s spaces.
  [[nodiscard]] bool parse(std::string_view text, const Language* language);
  /// The value as the import dialog and the summary show it (Option.getValue().toString()).
  [[nodiscard]] std::string shown() const;
};

/// OptionUtils: the value of the option called `name`, or `fallback` without one.
[[nodiscard]] bool option_bool(const std::vector<Option>& options, std::string_view name, bool fallback);
[[nodiscard]] std::int64_t option_long(const std::vector<Option>& options, std::string_view name, std::int64_t fallback);
[[nodiscard]] std::string option_string(const std::vector<Option>& options, std::string_view name, std::string fallback);
[[nodiscard]] std::optional<AddressValue> option_address(const std::vector<Option>& options, std::string_view name);
/// A Choices option's chosen names, in the choices' order.
[[nodiscard]] std::vector<std::string> option_choices(const std::vector<Option>& options, std::string_view name);

/// What a load says along the way (MessageLog), for the import summary: a blank message is
/// dropped, and past the first 500 the rest are only counted.
class MessageLog {
 public:
  static constexpr std::size_t kMaxCount = 500;
  /// appendMsg(message).
  void append(std::string message);
  /// appendMsg(originator, message): "originator> message".
  void append(std::string_view originator, std::string_view message) { append(std::string(originator) + "> " + std::string(message)); }
  /// The deprecated error(originator, message), which is appendMsg's.
  void error(std::string_view origin, std::string_view message) { append(origin, message); }
  /// The messages kept, the first 500.
  [[nodiscard]] const std::vector<std::string>& lines() const { return lines_; }
  /// How many there were, those dropped past 500 too.
  [[nodiscard]] std::size_t count() const { return count_; }
  [[nodiscard]] bool empty() const { return count_ == 0; }
  void clear() {
    lines_.clear();
    count_ = 0;
  }
  /// toString: a line a message, after a warning of how many weren't kept.
  [[nodiscard]] std::string text() const;

 private:
  std::vector<std::string> lines_;
  std::size_t count_ = 0;
};

/// What finding load specs needs of the install: its languages, opinions and profile.
struct Environment {
  const lang::LanguageRegistry& languages;
  const lang::OpinionService& opinions;
  const compat::Profile& profile;
  /// The install's root, for the native tools a load runs (the PE loader's GNU demangler); empty
  /// where there's none, and then a load does without them, as Java does when they won't start.
  std::filesystem::path install = {};
};

/// Bytes a ChangeSet's file_bytes items take by name, kept alive with the result.
struct Attachment {
  std::shared_ptr<const void> owner;
  std::span<const std::byte> bytes;
};

/// What a new program a load makes is, before anything is in it.
struct ProgramIdentity {
  std::string name;
  /// Where it goes under the destination folder: "" for there, or a path for a library's.
  std::string folder;
  std::string language;
  std::string compiler_spec;
  /// The image base it starts with, in the default space; nothing leaves the language's default.
  std::optional<std::uint64_t> image_base;
  /// Program Information's "Executable Format"; the loader's name if empty.
  std::string format;
};

/// A memory block of the program being built, as a loader asks after it.
struct BlockInfo {
  std::string name;
  AddressValue start;
  std::uint64_t length = 0;
  int flags = 0;  ///< MemoryBlockDB's: read 4, write 2, execute 1, volatile 8, artificial 16
  bool initialized = false;
  bool overlay = false;
  std::optional<std::string> comment;
  [[nodiscard]] bool contains(const AddressValue& a) const { return a.space == start.space && a.offset >= start.offset && a.offset - start.offset < length; }
};

/// The program a loader builds. It writes through ChangeSet items, each applied at once,
/// and may ask what's there so far. The importer's lives in the app; a worker's would forward
/// both across.
class ProgramSink {
 public:
  virtual ~ProgramSink() = default;
  /// Applies an item: what it made (changeset::Applier), or its error.
  [[nodiscard]] virtual Result<changeset::Value> apply(changeset::Item item) = 0;
  /// Bytes that later items take by name.
  virtual void attach(std::string name, Attachment bytes) = 0;

  /// Its memory blocks, in address order.
  [[nodiscard]] virtual std::vector<BlockInfo> blocks() const = 0;
  /// Every address space's name, overlays included.
  [[nodiscard]] virtual std::vector<std::string> spaces() const = 0;

  /// A symbol at an address, as a loader asks after it.
  struct SymbolInfo {
    std::int64_t id = 0;
    std::string name;
    bool primary = false;
    bool function = false;
    std::string source;  ///< SourceType's name: "IMPORTED", "DEFAULT" …
    std::int64_t parent = 0;  ///< getParentNamespace's id; 0 is the global namespace
  };
  /// A namespace: its symbol id (0 for the global namespace) and its name ("Global" for that).
  struct NamespaceInfo {
    std::int64_t id = 0;
    std::string name;
  };
  [[nodiscard]] virtual std::vector<SymbolInfo> symbols_at(const AddressValue& at) const = 0;
  [[nodiscard]] virtual std::optional<SymbolInfo> primary_symbol(const AddressValue& at) const = 0;
  /// SymbolTable.getLabelOrFunctionSymbols(name, null): the global labels and functions so named.
  struct NamedSymbol {
    AddressValue at;
    SymbolInfo symbol;
    bool pinned = false;
  };
  [[nodiscard]] virtual std::vector<NamedSymbol> global_symbols_named(const std::string& name) const = 0;
  /// SymbolTable.getExternalEntryPointIterator: the entry points, in address order.
  [[nodiscard]] virtual std::vector<AddressValue> entry_points() const = 0;
  /// Where in [first, last] there are symbols, in order.
  [[nodiscard]] virtual std::vector<AddressValue> symbol_addresses(const AddressValue& first, const AddressValue& last) const = 0;
  /// Whether a function starts there, and whether it's a thunk.
  [[nodiscard]] virtual std::optional<bool> function_at(const AddressValue& at) const = 0;
  /// The instruction or data holding an address.
  struct UnitInfo {
    AddressValue start;
    std::uint64_t length = 0;
    bool instruction = false;
    std::optional<std::string> data_type;  ///< for data starting there: its type's name
    std::optional<std::string> data_path;  ///< and its path
  };
  [[nodiscard]] virtual std::optional<UnitInfo> unit_containing(const AddressValue& at) const = 0;
  /// The flow type of the instruction starting there (FlowType's name: "UNCONDITIONAL_CALL" …).
  [[nodiscard]] virtual std::optional<std::string> flow_type(const AddressValue& at) const = 0;
  /// The scalars of the instruction starting there, by operand (getOpObjects).
  struct ScalarInfo {
    int op = 0;
    std::int64_t value = 0;
    int bits = 0;
    bool is_signed = false;
  };
  [[nodiscard]] virtual std::vector<ScalarInfo> scalars(const AddressValue& at) const = 0;
  /// The instructions and data that start in [first, last], in address order.
  [[nodiscard]] virtual std::vector<UnitInfo> units_in(const AddressValue& first, const AddressValue& last) const = 0;
  /// Where a comment on an address is kept (AppendCommentCmd.getCodeUnit): the start of the
  /// instruction holding it, or of the innermost data component there (Data.getPrimitiveAt), or
  /// the address itself; nothing outside memory.
  [[nodiscard]] virtual std::optional<AddressValue> comment_unit(const AddressValue& at) const = 0;
  /// The comment of a kind ("EOL", "PRE", "POST", "PLATE", "REPEATABLE") of the code unit a
  /// comment on an address is kept on (comment_unit), as its getComment gives it: data with no
  /// EOL comment of its own gives its component definition's.
  [[nodiscard]] virtual std::optional<std::string> comment(const AddressValue& at, const std::string& kind) const = 0;
  /// ReferenceManager.getReferencesFrom: where the references from an address go, by operand.
  struct ReferenceInfo {
    AddressValue to;
    std::string type;  ///< the RefType's name: "DATA", "UNCONDITIONAL_CALL" …
    int op = 0;
  };
  [[nodiscard]] virtual std::vector<ReferenceInfo> references_from(const AddressValue& from) const = 0;
  /// The bytes there now; nothing unless every one is initialized memory.
  [[nodiscard]] virtual std::optional<std::vector<std::byte>> read(const AddressValue& at, std::size_t n) const = 0;
  /// The file's own bytes there, before relocations changed them (FileBytes' original layer).
  [[nodiscard]] virtual std::optional<std::vector<std::byte>> read_original(const AddressValue& at, std::size_t n) const = 0;
  /// The function whose body holds an address, if any (SymbolTable.getNamespace of a memory address).
  [[nodiscard]] virtual std::optional<NamespaceInfo> function_containing(const AddressValue& at) const = 0;
  /// NamespaceUtils.getNamespace: the first namespace, class or library (not a function) of that
  /// name in a namespace.
  [[nodiscard]] virtual std::optional<std::int64_t> namespace_named(std::int64_t parent, const std::string& name) const = 0;
  /// ExternalManager's library of that name (the first Library symbol so named): its id and path.
  struct LibraryInfo {
    std::int64_t id = 0;
    std::optional<std::string> path;
  };
  [[nodiscard]] virtual std::optional<LibraryInfo> library_named(const std::string& name) const = 0;
  /// EquateTable.getEquate(name).getValue().
  [[nodiscard]] virtual std::optional<std::int64_t> equate_value(const std::string& name) const = 0;
  /// BookmarkManager.getBookmark(address, type, category) != null.
  [[nodiscard]] virtual bool has_bookmark(const AddressValue& at, const std::string& type, const std::string& category) const = 0;
  /// A named data type as DataTypeManager.getDataType(category, name) finds it, the program's or
  /// else a built-in in the root ("undefined" there is DEFAULT): what DtParser asks of it.
  struct TypeInfo {
    enum class Kind { Default, Builtin, Pointer, Array, Structure, Union, Enum, Typedef, Function };
    Kind kind = Kind::Builtin;
    std::string path;          ///< what an item names it by ("/cat/name", or a built-in's name)
    std::string name;          ///< getName
    std::string display_name;  ///< getDisplayName
    std::string path_name;     ///< getPathName
    int length = 0;            ///< getLength: -1 for a dynamic type or a function definition
    int aligned_length = 0;    ///< getAlignedLength
    /// The same once the program holds it: a built-in the program doesn't hold yet is the built-in
    /// manager's, measured under the default data organization until it's resolved.
    int program_length = 0, program_aligned_length = 0;
    bool zero_length = false;  ///< isZeroLength
    bool dynamic = false;      ///< a Dynamic built-in (a string)
    bool factory = false;      ///< a FactoryDataType
    std::string java_class;    ///< a built-in's
  };
  [[nodiscard]] virtual std::optional<TypeInfo> data_type(const std::string& category, const std::string& name) const = 0;
  /// The data organization's pointer size.
  [[nodiscard]] virtual int pointer_size() const = 0;
  /// StackFrame.isParameterOffset for a new function (the compiler spec's default convention).
  [[nodiscard]] virtual bool is_parameter_offset(std::int64_t offset) const = 0;
  /// Whether a program option is set (Options.contains).
  [[nodiscard]] virtual bool has_option(const std::string& list, const std::string& name) const = 0;
  /// Whether a user property map has a value at an address (PropertyMap.hasProperty).
  [[nodiscard]] virtual bool has_property(const std::string& map, const AddressValue& at) const = 0;
  /// Listing.getDefaultRootModule().getChildren(): the first program tree's root's children, in
  /// order, each with whether it's a fragment and, for a fragment that isn't empty, its least
  /// and greatest addresses.
  struct GroupInfo {
    std::string name;
    bool fragment = false;
    std::optional<AddressValue> min, max;
  };
  [[nodiscard]] virtual std::vector<GroupInfo> root_groups() const { return {}; }
};

/// What a loader makes its programs with.
class ProgramFactory {
 public:
  virtual ~ProgramFactory() = default;
  /// A new, empty program, with the program information and image base every Ghidra loader gives
  /// one (AbstractProgramLoader.createProgram). It lives as long as the load.
  [[nodiscard]] virtual Result<ProgramSink*> create(const ProgramIdentity& identity) = 0;
};

/// Applies a ChangeSet that was made whole, with its attachments, item by item.
[[nodiscard]] Result<void> apply_all(ProgramSink& sink, const changeset::ChangeSet& changes, std::map<std::string, Attachment> attachments = {});

/// What the program being loaded into holds, for a loader to check against (loadInto).
struct ExistingProgram {
  struct Block {
    std::string space;
    std::uint64_t start = 0, end = 0;  ///< inclusive
    std::string name;
  };
  std::vector<Block> blocks;
  std::vector<std::string> spaces;  ///< every space's name, overlays included
  std::string name;                 ///< Program.getName
  std::string executable_format;    ///< getExecutableFormat
  std::string executable_location;  ///< getExecutablePath: where its file was imported from
  std::uint64_t image_base = 0;     ///< getImageBase's offset, in the default space
  std::string language;           ///< getLanguageID
  std::string compiler_spec;      ///< getCompilerSpec().getCompilerSpecID()
};

/// What a loader instance keeps from one load of an import to the next (the program, then its
/// libraries, in turn), where Ghidra's instance does: AbstractPeDebugLoader's comment maps, the
/// comments collected after processComments set the rest, which the next load sets.
struct LoadSession {
  /// By kind (plate, pre, post, eol), then by address (space, offset).
  std::array<std::map<std::pair<std::string, std::uint64_t>, std::string>, 4> pe_comments;
};

/// One load: of what, how, and into what.
struct LoadRequest {
  const ByteProvider& provider;
  const LoadSpec& spec;
  const std::vector<Option>& options;
  const Language& language;
  const Environment& environment;
  MessageLog& log;
  /// The program's name: the file's, unless the import names it.
  std::string program_name;
  /// For loadInto: what's there already.
  const ExistingProgram* into = nullptr;
  const std::atomic<bool>* canceled = nullptr;
  /// The import's, shared by its loads in turn; none for a load of its own.
  LoadSession* session = nullptr;
  /// A file the load reads besides its own (DbgLoader's parent PE), by the path Java opens:
  /// the importer opens it, so loaders still open no files. None: there's no such file.
  std::function<Result<ByteProvider>(const std::string& path)> open_related;
  /// Geryon's settings a loader reads (import.dbg_comments …), by key; none for the defaults.
  const std::map<std::string, std::string>* settings = nullptr;

  void check_canceled() const;
  /// A setting's value, `fallback` without one.
  [[nodiscard]] std::string setting(std::string_view key, std::string fallback) const;
};

/// A Ghidra loader, ported (Loader and AbstractProgramLoader): it finds which languages a file
/// can load as, offers options, and turns the file into a ChangeSet for a new program. Loaders
/// read only the file and the install: they never see a program, so they can move into a
/// sandboxed worker.
class Loader {
 public:
  virtual ~Loader() = default;
  /// Loader.getName: what Ghidra calls it ("Raw Binary", "Executable and Linking Format (ELF)" …).
  [[nodiscard]] virtual std::string_view name() const = 0;
  [[nodiscard]] virtual Tier tier() const = 0;
  [[nodiscard]] virtual int tier_priority() const = 0;
  [[nodiscard]] virtual bool supports_load_into() const { return false; }
  /// Whether it can only add to a program: its load of a new one always fails, as Java's does
  /// (MapLoader, DefLoader and DbgLoader, which want a PE to add to).
  [[nodiscard]] virtual bool adds_only() const { return false; }
  /// isFallback: it's asked only when no loader but Raw Binary takes the file (ComLoader, whose
  /// files have no header to know them by).
  [[nodiscard]] virtual bool is_fallback() const { return false; }
  /// findSupportedLoadSpecs. An IoError means it doesn't take the file.
  [[nodiscard]] virtual std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const = 0;
  /// getDefaultOptions; `into` for loadInto.
  [[nodiscard]] virtual std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language,
                                                            const ExistingProgram* into) const;
  /// validateOptions: what's wrong with them, if anything.
  [[nodiscard]] virtual std::optional<std::string> validate_options(const ByteProvider& provider, const LoadSpec& spec,
                                                                    const std::vector<Option>& options, const Language& language,
                                                                    const ExistingProgram* into) const;
  /// loadProgram: makes the programs this file holds, through `programs`.
  [[nodiscard]] virtual Result<void> load(const LoadRequest& request, ProgramFactory& programs) const = 0;
  /// loadProgramInto: adds this file to the program `into` builds on (`request.into` describes it).
  [[nodiscard]] virtual Result<void> load_into(const LoadRequest& request, ProgramSink& into) const;
  /// getPreferredFileName: what an import names the program when it isn't given a name; by
  /// default the file's name with each run of \\ : | made a /.
  [[nodiscard]] virtual std::string preferred_file_name(std::string_view file_name) const;
  /// shouldApplyProcessorLabelsByDefault.
  [[nodiscard]] virtual bool processor_labels_by_default() const { return false; }
  /// An AbstractLibrarySupportLoader: it has library_options(), and after a load the importer
  /// links the program's libraries in the project.
  [[nodiscard]] virtual bool supports_libraries() const { return false; }
  /// Whether ExternalSymbolResolver runs after the libraries are linked (ElfLoader's
  /// postLoadProgramFixups).
  [[nodiscard]] virtual bool resolves_external_symbols() const { return false; }
  /// shouldSearchAllPaths: whether the libraries are searched for on disk even when the
  /// options don't load them, to be loaded for the fixups and not kept (PE's ordinal lookup,
  /// Mach-O's re-exports of the program being imported).
  [[nodiscard]] virtual bool search_all_paths(const std::vector<Option>& options, const ByteProvider& primary, const LoadSpec& spec,
                                              const Environment& environment) const {
    (void)options, (void)primary, (void)spec, (void)environment;
    return false;
  }
  /// Mach-O's "Perform Reexports": a loaded library's re-exported libraries are queued at its
  /// depth, and each program takes thunks to what they export.
  [[nodiscard]] virtual bool performs_reexports(const std::vector<Option>& options) const {
    (void)options;
    return false;
  }
  /// getReexportPaths: the libraries a file re-exports (LC_REEXPORT_DYLIB), in order.
  [[nodiscard]] virtual std::vector<std::string> reexported_libraries(const ByteProvider& provider, const LoadSpec& spec, const Environment& environment) const {
    (void)provider, (void)spec, (void)environment;
    return {};
  }
  /// Whether its loads hand the next one something through the session, so an import's
  /// libraries load one at a time, in order.
  [[nodiscard]] virtual bool uses_session() const { return false; }
  /// AbstractOrdinalSupportLoader's "Perform Library Ordinal Lookup": names for what's imported
  /// by ordinal, from the libraries' symbol tables.
  /// isValidSearchPath: whether a library search path that's a file (`file`, opened) is one to
  /// look in for a program loaded with `spec` in `language`.
  [[nodiscard]] virtual bool valid_search_path(const ByteProvider& file, const LoadSpec& spec, const Language& language) const {
    (void)file;
    (void)spec;
    (void)language;
    return true;
  }
  [[nodiscard]] virtual bool ordinal_lookup(const std::vector<Option>& options) const {
    (void)options;
    return false;
  }
  /// An AbstractOrdinalSupportLoader: its postLoadCleanup runs LibraryLookupTable.cleanup, the
  /// option on or not.
  [[nodiscard]] virtual bool supports_ordinals() const { return false; }
  /// getLibraryNameComparator: below, equal to or above 0 as one library name sorts against
  /// another, 0 for the same library. By default their file names, exactly.
  [[nodiscard]] virtual int compare_library_names(std::string_view a, std::string_view b) const;
  /// MachoLoader's lookupLibraryInFs and lookupLibraryInFolder: a library not found where it's
  /// named may be in a framework's "Versions" folder, under its first version.
  [[nodiscard]] virtual bool versioned_frameworks() const { return false; }

  /// createArg: "-loader" and the name.
  [[nodiscard]] static std::string argument(std::string_view name) { return "-loader-" + std::string(name); }
};

/// AbstractProgramLoader's names for the options every program loader has.
inline constexpr std::string_view kApplyLabelsOption = "Apply Processor Defined Labels";
// AbstractLibrarySupportLoader's.
inline constexpr std::string_view kLinkExistingOption = "Link Existing Project Libraries";
inline constexpr std::string_view kLinkSearchFolderOption = "Project Library Search Folder";
inline constexpr std::string_view kLoadLibrariesOption = "Load Libraries From Disk";
inline constexpr std::string_view kLibrarySearchPathsOption = "Library Search Paths";
inline constexpr std::string_view kLibraryDepthOption = "Recursive Library Load Depth";
inline constexpr std::string_view kLibraryDestinationOption = "Library Destination Folder";
inline constexpr std::string_view kMirrorLayoutOption = "Mirror Library Disk Layout";
inline constexpr std::string_view kLoadOnlyLibrariesOption = "Only Load Libraries";

/// FilenameUtils.getName: what follows the last slash or backslash.
[[nodiscard]] std::string_view file_name_of(std::string_view path);
/// new SimpleDateFormat("EEE MMM dd HH:mm:ss zzz yyyy").parse, as Date.toString writes a date: the
/// millisecond, or none where it won't parse. Zones: GMT, UTC, GMT±hh:mm, ±hhmm, and the host's
/// own.
[[nodiscard]] std::optional<std::int64_t> parse_java_date(std::string_view text);
/// Character.digit(c, radix): a Latin letter's (fullwidth too) or a BMP decimal digit's value,
/// -1 if it isn't one below `radix`.
[[nodiscard]] int java_char_digit(char16_t c, int radix);
/// String.compareTo, and String.CASE_INSENSITIVE_ORDER (over ASCII letters).
[[nodiscard]] int java_compare(std::string_view a, std::string_view b);
[[nodiscard]] int java_compare_ignore_case(std::string_view a, std::string_view b);

/// AbstractLibrarySupportLoader.getDefaultOptions' own, after the base loader's. The folders are
/// project paths, empty for none.
[[nodiscard]] std::vector<Option> library_options(bool mirror_layout = false);
inline constexpr std::string_view kAnchorLabelsOption = "Anchor Processor Defined Labels";
/// AbstractOrdinalSupportLoader's.
inline constexpr std::string_view kOrdinalLookupOption = "Perform Library Ordinal Lookup";

/// Every native loader, ordered as Ghidra's LoaderMap: by tier, then tier priority, then name.
[[nodiscard]] std::span<const Loader* const> all_loaders();
[[nodiscard]] const Loader* find_loader(std::string_view name);

/// The load specs each loader finds for a file, in loader order (LoaderService.getSupportedLoadSpecs).
struct SupportedSpecs {
  const Loader* loader = nullptr;
  std::vector<LoadSpec> specs;
};
[[nodiscard]] std::vector<SupportedSpecs> supported_load_specs(const ByteProvider& provider, const Environment& environment);
/// What the file is, where it's one of the Apple inputs left to Ghidra's import (a whole
/// dyld shared cache, a dylib extracted from one, a kernelcache); none for anything else.
[[nodiscard]] std::optional<std::string> left_to_ghidra(const ByteProvider& provider);

/// LoadSpecChooser: the first preferred spec (CHOOSE_THE_FIRST_PREFERRED), or with a language
/// given, the first for it and the compiler spec (LcsHintLoadSpecChooser; with no compiler spec,
/// the language's default).
[[nodiscard]] std::optional<LoadSpec> choose_load_spec(const std::vector<SupportedSpecs>& supported, const lang::LanguageRegistry& languages,
                                                       std::string_view language = {}, std::string_view compiler_spec = {});

}  // namespace geryon::loaders
