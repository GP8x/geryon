#pragma once

// DataTypeManagerDB.resolve of a type from outside the program, and what it compares with:
// the program's own types, read from this step's records.

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <tuple>
#include <string>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/schema.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/types.hh"

namespace geryon::edit {
class Editor;
class TypeMaker;
}

namespace geryon::edit::detail {

enum class ConflictResult : std::uint8_t { RenameAndAdd, UseExisting, ReplaceExisting };
/// What CategoryDB.moveDataType does with a type moved where its name is taken.
struct MoveDecision {
  enum class What : std::uint8_t { Move, Nothing, Replace, UseExisting, Rename };
  What what = What::Move;
  std::int64_t existing = 0;  ///< the type of its name there
  std::string name;           ///< Rename: the moved type's new name
};

/// A DataTypeConflictHandler: its kind, and whether it's what getSubsequentHandler gave.
struct Handler {
  ConflictHandler kind = ConflictHandler::Default;
  bool subsequent = false;

  [[nodiscard]] Handler next() const;  ///< getSubsequentHandler
  [[nodiscard]] bool should_update() const;
};

/// BuiltInSourceArchive.INSTANCE.
[[nodiscard]] SourceArchive builtin_source();
/// UniversalIdGenerator.nextID.
[[nodiscard]] std::int64_t new_universal_id();

class Resolver {
 public:
  explicit Resolver(Editor& editor);
  ~Resolver();
  Resolver(const Resolver&) = delete;
  Resolver& operator=(const Resolver&) = delete;

  /// Cuts the views' graphs, so their cycles free when this goes: none may be used after.
  void cut_views();
  /// Weak references to every view this holds, for a caller that lets this go uncut.
  void watch_views(std::vector<std::weak_ptr<DataType>>& out) const;
  /// Views of a type's own records only: a composite without its components and a function
  /// definition without its return and parameters (what a typedef, pointer or array refers to is
  /// still there). For a caller that reads stored types often and their members seldom.
  void set_shallow(bool shallow) { shallow_ = shallow; }
  /// A composite's view with its components, each of them shallow (set_shallow): what an edit of
  /// the composite reads of what it holds (their kinds, ids and names; lengths go by id). A
  /// function definition's has its return and parameters, shallow.
  [[nodiscard]] Result<DataTypePtr> view_with_shallow_members(std::int64_t id);
  /// A view as set_shallow has them, whatever this resolver's mode: its own records only.
  [[nodiscard]] Result<DataTypePtr> view_shallow(std::int64_t id);
  /// The TypeMaker this builds with, kept as long as this is (its types go with it).
  [[nodiscard]] TypeMaker& maker();
  /// DataTypeManagerDB.replace: existing's users given the replacement, then existing gone.
  Result<void> replace(std::int64_t existing, std::int64_t replacement);
  /// CompositeDB.repack of a packed stored composite, its holders told of a new size.
  /// repack(true, notify): an automatic change; with `notify`, its holders told of a new size or
  /// alignment.
  Result<void> repack(std::int64_t id, bool notify = true);
  /// doCompositeFixup: every composite laid out again under the data organization now in force,
  /// each after those it holds (getAllCompositesInPostDependencyOrder): a packed one repacked,
  /// another's components fitted to their types' lengths (fixupComponents); none telling holders.
  Result<void> fixup_composites();
  /// StructureDB's and UnionDB's fixupComponents, for one that isn't packed.
  Result<void> fixup_components(std::int64_t id);
  /// The typedefs and arrays of a type whose length or alignment changed, their own as it now is,
  /// on and up: what's read of them in the step that follows (getLength of a typedef or an array is
  /// its base's, as it is now). The composites holding them aren't told.
  Result<void> derived_changed(std::int64_t id);
  /// getDependencyConflictHandler.
  [[nodiscard]] Handler dependency() const;
  /// DataType.replaceWith of a stored type: `type`'s definition taken in place.
  [[nodiscard]] Result<void> replace_with(std::int64_t existing, const DataTypePtr& type);
  /// A stored composite edited as its DB object edits itself: `type`, a copy of it changed, stored
  /// as it is (a packed one packed again, as Java's repack does), its holders told of a new size.
  /// With `always_stamp` false its change time moves only with a new length or alignment, as
  /// UnionDB's add, insert and delete leave it (repack(false, true)).
  [[nodiscard]] Result<void> store_edited(std::int64_t existing, const DataTypePtr& type, SizeNotice notice = SizeNotice::Always, bool always_stamp = true) {
    return replace_composite(existing, type, true, true, notice, always_stamp);
  }

  /// DataTypeManagerDB.resolve(type, handler); no handler for the one a nested resolve gets.
  [[nodiscard]] Result<std::int64_t> resolve(const DataTypePtr& type, std::optional<Handler> handler);
  /// A stored type as Java's DataTypeDB has it now, made from this step's records; none for
  /// NULL_DATATYPE_ID. Kept until the type changes.
  [[nodiscard]] Result<DataTypePtr> view(std::int64_t id);
  /// DataTypeDB.isEquivalent(existing, other, handler).
  [[nodiscard]] Result<bool> equivalent(const DataTypePtr& existing, const DataTypePtr& other, std::optional<Handler> handler);
  /// A handler's resolveConflict(added, existing) on its own (GoFunctionMultiReturn asks the DWARF one).
  [[nodiscard]] Result<ConflictResult> resolve_conflict(Handler handler, const DataTypePtr& added, const DataTypePtr& existing) {
    return conflict(handler, added, existing);
  }
  /// CategoryDB.moveDataType's choice for a named stored type moved to `category`: moved, nothing
  /// (it's there), or, where another of its name is, what the handler's resolveConflict says.
  [[nodiscard]] Result<MoveDecision> decide_move(std::int64_t id, std::int64_t category, Handler handler);
  /// DataType.copy of a stored type: its definition with an identity of its own (a new universal
  /// id, no source archive, made now); a pointer's, array's or built-in's as it is.
  [[nodiscard]] Result<DataTypePtr> copy_of(std::int64_t id);
  /// The resolves the outermost resolve put off (processResolveQueue), then the conflict queue.
  [[nodiscard]] Result<std::int64_t> finish(std::int64_t resolved, Handler outermost);
  /// A type the editor describes, as resolve is given it: a stored one as the program's own, the
  /// rest as the Java that describes them makes them, now and with no source (type_spec.cc).
  [[nodiscard]] Result<DataTypePtr> of(const TypeSpec& type);
  [[nodiscard]] Result<DataTypePtr> of(const DefinedType& type);
  /// A whole definition as StructureDataType, UnionDataType, EnumDataType, TypedefDataType or
  /// FunctionDefinitionDataType has it once built, with the checks they make as it's built.
  [[nodiscard]] Result<DataTypePtr> of(const TypeDefinition& definition);

 /// What `parent` does when `id` changes size (dataTypeSizeChanged): one holder of size_changed.
  [[nodiscard]] Result<void> holder_size_changed(std::int64_t parent, std::int64_t id);

 private:
  bool shallow_ = false;
  std::int64_t whole_top_ = -1;  ///< view_with_shallow_members: the one composite viewed whole
  [[nodiscard]] bool stored_now(std::int64_t id);
  [[nodiscard]] DataTypePtr deleted_type(std::int64_t id);
  /// A composite's components or a function definition's return and parameters read into its
  /// view, each viewed in this resolver's mode.
  Result<void> load_members(std::int64_t id, DataType& out);
  /// A view made whole in place: its members read if they weren't, and all it reaches made whole.
  Result<void> deepen(std::int64_t id, const DataTypePtr& out, int& depth);
  Result<std::vector<db::Record>> rows_where(std::string_view table, int column, std::int64_t value);
  Result<std::int64_t> resolve_now(const DataTypePtr& type);
  Result<std::int64_t> resolve_builtin(const DataTypePtr& type);
  Result<std::int64_t> resolve_no_source(const DataTypePtr& type);
  Result<std::int64_t> resolve_with_source(const DataTypePtr& type);
  Result<std::int64_t> resolve_no_equivalent(const DataTypePtr& type, std::optional<SourceArchive> source);
  Result<std::int64_t> resolve_bitfield(const DataTypePtr& type);
  Result<std::int64_t> create_conflict(const DataTypePtr& type, std::optional<SourceArchive> source);
  Result<std::int64_t> create(const DataTypePtr& type, std::string name, std::optional<SourceArchive> source);
  Result<std::int64_t> create_pointer(const DataTypePtr& type, std::int64_t category);
  Result<std::int64_t> create_array(const DataTypePtr& type, std::int64_t category);
  Result<std::int64_t> create_builtin(const DataTypePtr& type, std::int64_t category);
  Result<std::int64_t> create_typedef(const DataTypePtr& type, std::string name, std::int64_t category, std::int64_t archive, std::int64_t universal);
  Result<std::int64_t> create_enum(const DataTypePtr& type, const std::string& name, std::int64_t category, std::int64_t archive, std::int64_t universal);
  Result<std::int64_t> create_composite(const DataTypePtr& type, const std::string& name, std::int64_t category, std::int64_t archive, std::int64_t universal);
  Result<std::int64_t> create_function(const DataTypePtr& type, const std::string& name, std::int64_t category, std::int64_t archive, std::int64_t universal);
  /// doReplaceWith of a composite with what `type` holds, its pointers put off; with `notify`, what
  /// holds it is told if its size or alignment changed.
  /// `as_is`: a composite that isn't packed is stored as `type` has it (each component's offset,
  /// length and ordinal, its count and length), as an edit of the DB object leaves it, not laid
  /// out again as doReplaceWith would.
  Result<void> replace_composite(std::int64_t id, const DataTypePtr& type, bool notify, bool as_is = false,
                                 SizeNotice notice = SizeNotice::Always, bool always_stamp = true);
  /// doReplaceWith of a function definition.
  Result<void> replace_function(std::int64_t id, const DataTypePtr& type);
  /// The alignment a packed union gives its bit-field, and the room (getBitFieldAllocation).
  int union_bitfield_alignment(std::int64_t bitfield);
  int union_bitfield_allocation(std::int64_t bitfield, int packing);
  /// doCheckedResolve: a pointer resolves first as one to undefined (`pointers` then set, for
  /// postPointerResolve), the rest as themselves; with `in_place`, a pointer too, as the DB
  /// object's own edits resolve one.
  Result<std::int64_t> checked_resolve(std::int64_t owner, const DataTypePtr& type, bool& pointers, bool in_place = false);
  /// ParameterDefinitionImpl.validateDataType: what a function definition's argument or return
  /// is resolved as, a fresh clone of the type.
  Result<DataTypePtr> parameter_type(const DataTypePtr& type, bool void_ok);
  /// postPointerResolve: the real pointers of a composite or function definition.
  Result<void> post_pointer_resolve(std::int64_t id, const DataTypePtr& definition, Handler handler);
  /// updateExistingDataType: false where the kinds don't allow it.
  Result<bool> update_existing(std::int64_t existing, const DataTypePtr& type, std::optional<SourceArchive> source);
  /// notifySizeChanged and notifyAlignmentChanged: what holds the type fits it again
  /// (dataTypeSizeChanged and dataTypeAlignmentChanged of each parent), on and up.
  Result<void> size_changed(std::int64_t id);
  Result<void> alignment_changed(std::int64_t id);
  /// repack(true, true) of a packed structure or a union: laid out again, its parents told.
  /// getParentDataTypes: what DT_PARENT_CHILD says holds the type, each once.
  Result<std::vector<std::int64_t>> parents(std::int64_t id);
  /// replace(existing, replacement), as far as types go.
  Result<void> resolve_source_archive(const SourceArchive& source);
  Result<std::optional<std::int64_t>> find_with_source(const SourceArchive& source, std::int64_t universal);
  Result<std::optional<std::int64_t>> find_equivalent_same_location(const DataTypePtr& type);
  /// getDataType(categoryPath, name): the type of its name where it would go, none made.
  Result<std::optional<std::int64_t>> by_name(const DataTypePtr& type);
  /// A pointer's or array's stored counterpart: the same pointers and arrays around its base, or
  /// around `base` where given.
  Result<std::optional<std::int64_t>> find_decorated(const DataTypePtr& type, std::optional<std::int64_t> base);
  /// DataType.replaceWith of the kind `existing` is.
  Result<std::optional<std::int64_t>> find_same_location(const DataTypePtr& type);
  Result<std::vector<std::int64_t>> same_location(const DataTypePtr& type);
  Result<std::string> unused_conflict_name(const DataType& type, std::int64_t category);
  /// resolveConflict, traced with GERYON_TRACE_RESOLVE.
  Result<ConflictResult> conflict(Handler handler, const DataTypePtr& added, const DataTypePtr& existing);
  Result<ConflictResult> decide_conflict(Handler handler, const DataTypePtr& added, const DataTypePtr& existing);
  /// conflict, the stored types read whole first where the handler looks inside them (DWARF's).
  Result<ConflictResult> conflict_whole(Handler handler, const DataTypePtr& added, const DataTypePtr& existing);
  // DWARFDataTypeConflictHandler (type_dwarf.cc): composites of the same layout, typedefs looked
  // through. The pairs already met, as identityHashCode keys them (a stored type is one object).
  using DwarfVisited = std::set<std::pair<std::pair<const DataType*, std::int64_t>, std::pair<const DataType*, std::int64_t>>>;
  Result<ConflictResult> dwarf_strict(const DataTypePtr& added, const DataTypePtr& existing, DwarfVisited& visited);
  Result<ConflictResult> dwarf_relaxed(const DataTypePtr& added, const DataTypePtr& existing, DwarfVisited& visited);
  Result<bool> dwarf_part(const DataType& full, const DataType& part, DwarfVisited& visited);
  /// DataType.getLength, as the type's own manager measures it.
  [[nodiscard]] int java_length(const DataType& type);
  Result<bool> equivalent_component(const DataType& owner, const DataType::Component& mine, const DataType::Component& other, std::optional<Handler> handler);
  Result<bool> equivalent_parameter(const DataType::Parameter& mine, const DataType::Parameter& other, std::size_t ordinal, std::optional<Handler> handler);
  Result<std::int64_t> category_of(const std::vector<std::string>& path);
  [[nodiscard]] std::vector<std::string> category_path(std::int64_t id);
  void changed(std::int64_t id);

  Editor& e_;
  /// What of(TypeDefinition) builds structures and unions with, kept as long as this: its types
  /// are let go when it is.
  std::unique_ptr<TypeMaker> maker_;
  std::optional<Handler> current_;  ///< currentHandler
  std::map<const DataType*, std::int64_t> resolved_;  ///< resolveCache
  /// The EquivalenceCache: by the stored type, then the other (its id if stored, else itself); no
  /// value while the two are being compared.
  using EquivalenceKey = std::tuple<std::int64_t, std::int64_t, const DataType*>;
  [[nodiscard]] static EquivalenceKey equivalence_key(std::int64_t existing, const DataType& other);
  std::map<EquivalenceKey, std::optional<bool>> equivalence_;
  std::vector<DataTypePtr> old_views_;  ///< views made before a change, kept so no address is reused
  std::map<std::int64_t, DataTypePtr> views_;
  /// How much of each view is read: 0 its own records (what a typedef, pointer, array or bit-field
  /// refers to included, as shallow views), 1 its members too (shallow), 2 all it reaches. A view
  /// is only ever read further, in place, so what holds it sees the rest.
  std::map<std::int64_t, int> view_depth_;
  std::map<std::int64_t, std::pair<std::string, std::int64_t>> categories_;  ///< id -> name, parent
  bool categories_read_ = false;
  std::set<std::int64_t> resolving_;  ///< types resolving their members (DataTypeDB.resolving)
  /// resolveQueue: what waits for its pointers, by id (ResolvePair's order), with its definition.
  std::map<std::int64_t, DataTypePtr> queue_;
  std::vector<std::int64_t> conflicts_;  ///< conflictQueue
  std::set<const DataType*> comparing_pointers_;  ///< each PointerDB's isEquivalentActive
  std::vector<DataTypePtr> kept_;        ///< what the caches point into, alive until the end
};

}  // namespace geryon::edit::detail
