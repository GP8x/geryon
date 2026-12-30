#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <utility>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/compat/compat.hh"

namespace geryon::db {
class Database;
struct Record;
struct RecordChange;
}

namespace geryon::program {

class Program;

/// PcodeDataTypeManager's meta-types.
enum Metatype : int {
  kMetaVoid = 14,
  kMetaUnknown = 12,
  kMetaInt = 11,
  kMetaUint = 10,
  kMetaBool = 9,
  kMetaCode = 8,
  kMetaFloat = 7,
  kMetaPtr = 6,
  kMetaPtrRel = 5,
  kMetaArray = 4,
  kMetaStruct = 3,
  kMetaUnion = 2,
};

/// DataTypeManagerDB's table kinds: the top byte of a data type id.
enum class TypeKind : int {
  Builtin = 0,
  Composite = 1,
  Array = 3,
  Pointer = 4,
  Typedef = 5,
  FunctionDef = 6,
  Parameter = 7,
  Enum = 8,
  BitField = 9,  ///< encoded in the id itself, no table
};

/// The kind a data type id says it is.
[[nodiscard]] constexpr TypeKind type_kind(std::int64_t id) { return static_cast<TypeKind>(static_cast<std::uint64_t>(id) >> 56); }

struct TypeComponent {
  int offset = 0;
  int length = 0;
  std::int64_t type = 0;
  std::optional<std::string> name;
  std::optional<std::string> comment;
  int ordinal = 0;
  std::int64_t key = 0;  ///< its Component Data Types record's
};

struct TypeParameter {
  std::int64_t type = 0;
  std::optional<std::string> name;
  int ordinal = 0;
  int length = 0;
  std::int64_t key = 0;  ///< its Function Parameters record's
  std::optional<std::string> comment;
};

/// A source archive a manager knows (SourceArchiveDB, the Data Type Archive IDs table): record 0
/// is the manager itself.
struct SourceArchiveRecord {
  std::int64_t id = 0;  ///< the archive's universal id, the manager's own for record 0
  std::string name;
  int type = 0;  ///< ArchiveType's ordinal: BUILT_IN, FILE, PROJECT, PROGRAM, TEMPORARY
  std::optional<std::string> domain_file_id;
  std::int64_t last_sync = 0;
  bool dirty = false;
};

/// One stored data type. Which fields are used depends on the kind.
struct DataTypeRecord {
  std::int64_t id = 0;
  TypeKind kind = TypeKind::Builtin;
  std::string name;
  std::int64_t category = 0;
  std::int64_t source_archive = 0;  ///< its Data Type Archive IDs record (0 local, 1 built-in)
  std::int64_t universal_id = 0;    ///< a typedef's, composite's, enum's or function definition's; 0 for none
  std::int64_t source_sync = 0;     ///< when it last matched its source archive's
  std::int64_t last_change = 0;
  const compat::BuiltinType* builtin = nullptr;
  std::int64_t target = -1;  ///< pointer/array element/typedef base/function return type
  int length = -1;           ///< pointer: stored (-1 default); array: element length; enum: size; composite: stored
  int count = 0;             ///< array dimension
  bool is_union = false;
  int num_components = 0;  ///< composite: stored, including undefined fillers
  int alignment = 1;         ///< composite: stored
  int computed_alignment = 0;  ///< composite whose record holds no alignment: what CompositeDB works out
  int packing = -1;          ///< composite: < 0 disabled, 0 default, > 0 explicit
  int min_alignment = 0;     ///< composite: its stored MinAlign (0 default, -1 machine, > 0 explicit)
  int flags = 0;             ///< function: 1 varargs, 2 noreturn
  int calling_convention = 0;
  int pointer_type = 0;               ///< typedef: its "ptr_type" default setting (1 image-base-relative)
  std::int64_t offset_mask = -1;      ///< typedef: its "offset_mask" default setting
  std::int64_t component_offset = 0;  ///< typedef: its "component_offset" default setting
  std::vector<TypeComponent> components;  ///< by ordinal
  std::vector<std::pair<std::string, std::int64_t>> values;  ///< enum
  std::vector<std::optional<std::string>> value_comments;  ///< enum, by value as `values`
  std::vector<TypeParameter> params;      ///< function, by ordinal
  std::optional<std::string> comment;     ///< function: its description, none for null
  std::optional<std::string> description;  ///< composite, enum: its Comment column
  /// Its default settings (the Default Settings table, by name), a long or a string each: a
  /// typedef's pointer settings among them, as Settings.getValue gives them.
  std::vector<std::pair<std::string, std::variant<std::int64_t, std::string>>> settings;
};

/// The program's data types (ProgramDataTypeManager), read-only, with Ghidra's derived
/// names, paths, lengths and alignments. Built-in lengths and alignments come from the
/// compatibility profile, measured under the program's data organization.
class DataTypeManager {
 public:
  [[nodiscard]] static Result<DataTypeManager> load(const Program& program);
  /// The types of a data type archive's database, as FileDataTypeManager opens one read-only:
  /// measured under the compiler spec's organization if the archive names an architecture, else
  /// the one it stored (DataOrganizationImpl.restore), else the default. `name` is the file's
  /// without its extension.
  [[nodiscard]] static Result<DataTypeManager> open_archive(const db::Database& db, const compat::Profile& profile, std::string name);
  /// What load would give after these record changes, made in place: types, their members and
  /// categories added or changed. False, with the manager to be loaded again, for anything else
  /// (a deletion, settings, enum values).
  [[nodiscard]] bool apply_changes(const std::vector<db::RecordChange>& records);
  /// The types these records change (a type's own, its members', its parameters'), and what's laid
  /// out from them in turn: a typedef of one, an array of one, a composite holding one (a
  /// bit-field's base too). A pointer's size isn't its target's, so what points at one isn't.
  [[nodiscard]] std::set<std::int64_t> affected_by(const std::vector<db::RecordChange>& records) const;

  /// Every stored type, in a load's order (each table's in table order, by key).
  [[nodiscard]] auto all() const {
    return records_.order | std::views::transform([](const DataTypeRecord* t) -> const DataTypeRecord& { return *t; });
  }
  /// What getAllDataTypes lists, by path name: the types of every category reachable from
  /// the root, one per name in a category (a later table wins, as in CategoryDB's map).
  [[nodiscard]] const std::vector<const DataTypeRecord*>& listed() const;
  /// The structures that have this name, .conflict or not, as listed().
  [[nodiscard]] const std::vector<const DataTypeRecord*>& structures_named(const std::string& name) const;
  /// The first of listed() whose name or path is `text`, found without listing them all.
  [[nodiscard]] const DataTypeRecord* listed_named(std::string_view text) const;
  /// DataTypeManagerDB.findDataTypes(name): the listed types of that name and its .conflicts, by
  /// name then path.
  [[nodiscard]] std::vector<const DataTypeRecord*> named_like(std::string_view name) const;
  [[nodiscard]] const DataTypeRecord* find(std::int64_t id) const;
  /// The Ghidra version whose built-ins and layouts these are.
  [[nodiscard]] const compat::Profile& profile() const { return *profile_; }
  /// What a bit-field component's type id holds, if it is one.
  struct BitFieldType {
    int bit_size = 0;
    int bit_offset = 0;
    std::optional<std::int64_t> base;  ///< none: plain int
  };
  [[nodiscard]] std::optional<BitFieldType> bitfield(std::int64_t id) const;

  /// Names and paths for any id, including the default ("undefined"), bad ("-BAD-") and
  /// encoded bit-field ids.
  [[nodiscard]] std::string name(std::int64_t id) const;
  [[nodiscard]] std::string path(std::int64_t id) const;
  /// DataType.getDisplayName: as the name, but pointers to a type never show their size
  /// and arrays never show a dynamic base's element length.
  [[nodiscard]] std::string display_name(std::int64_t id) const;
  [[nodiscard]] int length(std::int64_t id) const;
  [[nodiscard]] int alignment(std::int64_t id) const;
  /// DataType.getAlignedLength: a built-in's length padded to its size alignment; a
  /// typedef's base's; every other type's length.
  [[nodiscard]] int aligned_length(std::int64_t id) const;
  /// PcodeDataTypeManager.getMetatype: how the decompiler (and parameter assignment)
  /// classifies a type.
  [[nodiscard]] int metatype(std::int64_t id) const;
  /// DataType.isZeroLength: an empty composite, a zero-element array, or a typedef of one.
  [[nodiscard]] bool zero_length(std::int64_t id) const;
  /// TypeDef.getBaseDataType: through every typedef; other ids unchanged.
  [[nodiscard]] std::int64_t typedef_base(std::int64_t id) const;
  /// The alignment of a pointer of `len` bytes.
  [[nodiscard]] int pointer_alignment(int len) const;
  struct Metrics {
    int length = -1, alignment = 1, aligned_length = -1, metatype = 12;
  };
  /// A built-in's measures by Java class, whether or not the program stores it
  /// ("ghidra.program.model.data.Undefined4DataType").
  [[nodiscard]] Metrics builtin_metrics(std::string_view java_class) const;
  /// The category path of any id ("/" for built-ins, the default type and bit-fields).
  [[nodiscard]] std::string type_category(std::int64_t id) const;
  [[nodiscard]] std::string category_path(std::int64_t category) const;
  /// The source archive's name: the program for local types, "BuiltInTypes" for built-ins.
  [[nodiscard]] std::string source_archive_name(const DataTypeRecord& t) const;
  /// FunctionDefinition.getPrototypeString(true).
  [[nodiscard]] std::string prototype(const DataTypeRecord& t) const;
  [[nodiscard]] std::string calling_convention_name(int id) const;
  [[nodiscard]] const compat::DataOrganization& organization() const { return *org_; }
  /// Which of the profile's organizations that is (its built-ins' metrics by this index).
  [[nodiscard]] int organization_index() const { return org_index_; }
  /// Measures under another of the profile's organizations from here on, the archive naming that
  /// architecture or none: what setProgramArchitecture changes before it's stored.
  void set_organization(std::size_t organization, std::optional<std::pair<std::string, std::string>> architecture);
  /// What kind of archive its own types say they're from (ArchiveType's ordinal): a type editor's
  /// private copy says its original's (CompositeViewerDataTypeManager.getType).
  void set_own_kind(int kind) { own_kind_ = kind; }
  /// DataTypeManager.getUniversalID: the database's id, what its local types' source archive is.
  [[nodiscard]] std::int64_t universal_id() const { return universal_id_; }
  /// getName: the program's or the archive's.
  [[nodiscard]] const std::string& manager_name() const { return name_; }
  /// The program architecture an archive names (its language and compiler spec ids), if any.
  [[nodiscard]] const std::optional<std::pair<std::string, std::string>>& architecture() const { return architecture_; }
  /// Every category reachable from the root, the root's "/" first, by path.
  [[nodiscard]] std::vector<std::string> category_paths() const;
  /// The source archives it knows, by record key.
  [[nodiscard]] const std::map<std::int64_t, SourceArchiveRecord>& source_archives() const { return archives_; }
  /// A type's source archive as getSourceArchive gives it: for a local type the manager itself
  /// (its universal id and name), none for pointers and arrays.
  [[nodiscard]] std::optional<SourceArchiveRecord> source_archive_of(const DataTypeRecord& t) const;
  /// DataOrganization.getSizeAlignment.
  [[nodiscard]] int size_alignment(int size) const;

 private:
  /// A type's own record, as load reads each table's.
  [[nodiscard]] DataTypeRecord read_type(std::string_view table, const db::Record& rec) const;
  /// A category's, an archive's or a calling convention's record.
  void read_side_record(std::string_view table, const db::Record& rec);
  /// A component, enum value or parameter, appended to its type's.
  void read_member(std::string_view table, const db::Record& rec);
  /// Targets and parameter types no type has, made the default (or null) as a load makes them.
  void check_targets(DataTypeRecord& t) const;
  [[nodiscard]] std::string name(std::int64_t id, int depth, bool display = false) const;
  [[nodiscard]] int length(std::int64_t id, int depth) const;
  [[nodiscard]] int alignment(std::int64_t id, int depth) const;
  /// BitFieldDBDataType.getBitFieldDataType's base as it reads it now: a typedef whose base (all
  /// typedefs followed) is an enum or an integer, an enum, or an integer built-in; anything else,
  /// or one that's gone, is none (and then int).
  [[nodiscard]] std::int64_t valid_bitfield_base(std::int64_t base) const;
  [[nodiscard]] bool reachable(std::int64_t category) const;
  /// CompositeDB.getAlignment for a composite whose record holds none.
  [[nodiscard]] int composite_alignment(const DataTypeRecord& t, int depth) const;
  void compute_alignments();

  [[nodiscard]] static Result<DataTypeManager> read(const db::Database& db, const compat::Profile& profile, std::size_t organization, std::string name);

  const Program* program_ = nullptr;
  const compat::Profile* profile_ = nullptr;
  std::string name_;
  std::optional<std::pair<std::string, std::string>> architecture_;
  std::optional<int> own_kind_;
  std::int64_t universal_id_ = 0;
  const compat::DataOrganization* org_ = nullptr;
  int org_index_ = 0;
  /// The types: each kept in place as others come, in a load's order, and by id. A copy's
  /// pointers are its own records'.
  struct Records {
    std::deque<DataTypeRecord> store;
    std::vector<DataTypeRecord*> order;
    std::unordered_map<std::int64_t, DataTypeRecord*> by_id;
    Records() = default;
    Records(const Records& o);
    Records& operator=(const Records& o);
    Records(Records&&) noexcept = default;
    Records& operator=(Records&&) noexcept = default;
    ~Records() = default;
  };
  /// A cache of pointers to the records: a copy starts without it (it would point at the other's).
  template <class T>
  struct Cache {
    T value{};
    Cache() = default;
    Cache(const Cache&) {}
    Cache& operator=(const Cache&) {
      value = T{};
      return *this;
    }
    Cache(Cache&&) noexcept = default;
    Cache& operator=(Cache&&) noexcept = default;
    ~Cache() = default;
  };
  Records records_;
  /// affected_by's reverse map (what each type is used by), made the first time and kept up as
  /// types change: the changed ones' entries done again.
  [[nodiscard]] std::vector<std::int64_t> types_used_by(const DataTypeRecord& t) const;
  [[nodiscard]] const std::unordered_map<std::int64_t, std::vector<std::int64_t>>& type_users() const;
  mutable std::optional<std::unordered_map<std::int64_t, std::vector<std::int64_t>>> users_;
  mutable std::unordered_map<std::int64_t, std::vector<std::int64_t>> uses_of_;
  mutable std::set<std::int64_t> users_stale_;
  std::map<std::int64_t, std::pair<std::string, std::int64_t>> categories_;  ///< id -> name, parent
  std::map<std::int64_t, SourceArchiveRecord> archives_;
  std::map<int, std::string> conventions_;
  mutable Cache<std::optional<std::vector<const DataTypeRecord*>>> listed_;  // from the first time they're wanted
  mutable Cache<std::unordered_map<std::string, std::vector<const DataTypeRecord*>>> structures_;
  /// Every type's id by its stored name, and by its path (from the first time they're wanted).
  mutable std::optional<std::unordered_map<std::string, std::vector<std::int64_t>>> by_name_, by_path_;
  mutable std::optional<std::map<std::string, std::vector<std::int64_t>>> by_base_name_;  ///< ids, in (name, path) order
};

/// Whether a table holds types, their members or what they're filed and found by (categories,
/// source archives, calling conventions, default settings): a change there changes the types.
[[nodiscard]] bool is_type_table(std::string_view table);

/// DataTypeUtilities.getNameWithoutConflict: drops a ".conflict[_][N]" suffix.
[[nodiscard]] std::string_view without_conflict(std::string_view name);

}  // namespace geryon::program
