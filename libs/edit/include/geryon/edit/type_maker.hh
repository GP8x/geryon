#pragma once

// DataTypeImpl's kinds as Java code builds them in a program's data type manager before it
// resolves them: StructureDataType, UnionDataType, EnumDataType, TypedefDataType,
// PointerDataType, ArrayDataType, FunctionDefinitionDataType and BitFieldDataType, made and
// edited as DWARF's and PDB's importers make and edit them, measured as the program's data
// organization measures them. The program's own types are views of them as they are now
// (DataType::program_id set), fresh after each change this makes. What Java throws is the error,
// in its words: an IllegalArgumentException is Errc::InvalidArgument, an InvalidDataTypeException
// Errc::Unsupported, an AssertException Errc::Internal.

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/edit/data_type.hh"

namespace geryon::edit {

class Editor;
namespace detail {
class Resolver;
}

class TypeMaker {
 public:
  using Component = DataType::Component;
  using Path = std::vector<std::string>;

  explicit TypeMaker(Editor& editor);
  ~TypeMaker();
  TypeMaker(const TypeMaker&) = delete;
  TypeMaker& operator=(const TypeMaker&) = delete;

  [[nodiscard]] Editor& editor() { return e_; }
  /// The program's data organization.
  [[nodiscard]] const compat::DataOrganization& organization();

  // Measures, as the type's manager has them.
  /// DataType.getLength: 1 for an empty composite, -1 for a function definition or a dynamic type.
  [[nodiscard]] int length(const DataType& t);
  [[nodiscard]] int aligned_length(const DataType& t);
  [[nodiscard]] int alignment(const DataType& t);
  /// isNotYetDefined: a composite with no components that isn't packed.
  [[nodiscard]] static bool not_yet_defined(const DataType& t);
  /// AbstractIntegerDataType (BooleanDataType included).
  [[nodiscard]] static bool is_integer(const DataType& t);
  /// Dynamic: a built-in without a length of its own.
  [[nodiscard]] bool is_dynamic(const DataType& t);
  /// DataType.getName: a pointer's and an array's made from what they hold.
  [[nodiscard]] static std::string name_of(const DataType& t);
  /// getDataTypePath's path name: the category (a pointer's and an array's are what they hold's).
  [[nodiscard]] static std::string path_of(const DataType& t);
  /// TypeDef.getBaseDataType: through every typedef.
  [[nodiscard]] static const DataTypePtr& typedef_base(const DataTypePtr& t);

  // The program's data type manager.
  /// A stored type as Java's DB object is now; none for NULL_DATATYPE_ID.
  [[nodiscard]] Result<DataTypePtr> stored(std::int64_t id);
  /// DataTypeManager.getDataType(categoryPath, name): none where there's no such type.
  [[nodiscard]] Result<DataTypePtr> find(const Path& category, const std::string& name);
  /// Category.getDataTypesByBaseName: the type of the base name, then its .conflict ones in the
  /// order the category's HashMap gives them.
  [[nodiscard]] Result<std::vector<DataTypePtr>> by_base_name(const Path& category, const std::string& name);
  /// DataTypeManager.resolve and addDataType: the stored type.
  [[nodiscard]] Result<DataTypePtr> resolve(const DataTypePtr& type, ConflictHandler handler);
  /// DataTypeManagerDB.findDataTypes(name, list): the types called `name` or a .conflict name of
  /// it, in the manager's sorted order (DataTypeComparator) as far as its scan goes there; DEFAULT
  /// alone for "undefined", none for a blank name.
  [[nodiscard]] Result<std::vector<DataTypePtr>> find_data_types(std::string_view name);
  /// BuiltInDataTypeManager.findDataTypes(name, list)'s first: its own instance, unmanaged.
  [[nodiscard]] DataTypePtr find_builtin(std::string_view name);
  /// DataType.replaceWith of a stored type: `type`'s definition taken in place.
  [[nodiscard]] Result<void> replace_stored_with(std::int64_t id, const DataTypePtr& type);
  /// EnumDB.add: the value added to a stored enum.
  [[nodiscard]] Result<void> add_stored_enum_value(const DataType& stored_enum, const std::string& name, std::int64_t value,
                                                  const std::optional<std::string>& comment = std::nullopt);

  // Built-ins.
  /// The built-in's own instance (IntegerDataType.dataType and its like), by Java class name.
  [[nodiscard]] DataTypePtr builtin(std::string_view java_class);
  /// The built-in called `name`, cloned into the program (BuiltInDataTypeManager's getDataType then
  /// clone); none for a name it doesn't have.
  [[nodiscard]] DataTypePtr builtin_named(std::string_view name);
  /// DataType.DEFAULT.
  [[nodiscard]] static const DataTypePtr& default_type();
  /// Undefined.getUndefinedDataType: undefined1 to undefined8, else an array of undefined1.
  [[nodiscard]] Result<DataTypePtr> undefined(int size);
  /// AbstractIntegerDataType.getSignedDataType and getUnsignedDataType: the program's int, short,
  /// long and long long for their sizes when `program_sizes`, else the fixed-size ones.
  [[nodiscard]] Result<DataTypePtr> signed_integer(int size, bool program_sizes);
  [[nodiscard]] Result<DataTypePtr> unsigned_integer(int size, bool program_sizes);
  /// AbstractFloatDataType.getFloatDataType.
  [[nodiscard]] Result<DataTypePtr> float_type(int size, bool program_sizes);

  // Constructors, in the program's manager.
  [[nodiscard]] DataTypePtr structure(Path category, std::string name, int length);
  [[nodiscard]] DataTypePtr union_type(Path category, std::string name);
  [[nodiscard]] DataTypePtr enumeration(Path category, std::string name, int length);
  [[nodiscard]] Result<DataTypePtr> typedef_type(Path category, std::string name, const DataTypePtr& base);
  /// DataTypeUtilities.getTypedefReplacement(typedef, enforceSizeMatch): a built-in for a typedef
  /// of its name (cTypedefBuiltInNameRemap), of the same signedness (and size, if enforced).
  [[nodiscard]] Result<DataTypePtr> typedef_replacement(const DataTypePtr& td, bool enforce_size_match = true);
  /// new PointerDataType(target, length): -1 (or 0) for the program's pointer size.
  [[nodiscard]] Result<DataTypePtr> pointer(const DataTypePtr& target, int length = -1);
  [[nodiscard]] Result<DataTypePtr> array(const DataTypePtr& element, int count, int element_length);
  [[nodiscard]] DataTypePtr function(Path category, std::string name);

  // Composites.
  /// StructureDataType.insertAtOffset.
  [[nodiscard]] Result<void> insert_at_offset(DataType& s, int offset, DataTypePtr type, int length, const std::optional<std::string>& name,
                                                     const std::optional<std::string>& comment);
  /// StructureDataType.replace(ordinal, ...): the index of the defined component made, none where
  /// there's none.
  [[nodiscard]] Result<std::optional<std::size_t>> replace(DataType& s, int ordinal, DataTypePtr type, int length, const std::optional<std::string>& name,
                                                           const std::optional<std::string>& comment);
  /// StructureDataType.replaceAtOffset.
  [[nodiscard]] Result<std::optional<std::size_t>> replace_at_offset(DataType& s, int offset, DataTypePtr type, int length,
                                                                     const std::optional<std::string>& name, const std::optional<std::string>& comment);
  /// Structure.insert(ordinal, ...) and Union.insert: before the component of that ordinal (a
  /// structure's undefined bytes count), at the end for the count.
  [[nodiscard]] Result<void> insert(DataType& c, int ordinal, DataTypePtr type, int length, const std::optional<std::string>& name,
                                    const std::optional<std::string>& comment);
  /// Structure.delete(ordinal) and Union.delete: an undefined byte of a structure removed too.
  [[nodiscard]] Result<void> delete_component(DataType& c, int ordinal);
  /// StructureDataType.deleteAtOffset: every component containing the offset.
  [[nodiscard]] Result<void> delete_at_offset(DataType& s, int offset);
  /// StructureDataType.deleteAll: no components and no length.
  void delete_all(DataType& s);
  /// StructureDataType.clearComponent: the component made undefined bytes.
  [[nodiscard]] Result<void> clear_component(DataType& s, int ordinal);
  /// StructureDataType.growStructure: undefined bytes added at the end (not packed only).
  [[nodiscard]] Result<void> grow(DataType& s, int amount);
  /// setToMachineAligned, setToDefaultAligned and setExplicitMinimumAlignment (align).
  void set_machine_aligned(DataType& c);
  void set_default_aligned(DataType& c);
  [[nodiscard]] Result<void> set_explicit_min_alignment(DataType& c, int alignment);
  /// setExplicitPackingValue.
  [[nodiscard]] Result<void> set_explicit_packing(DataType& c, int packing);
  /// new BitFieldDataType(base, bitSize, bitOffset): the bit offset within its storage's first byte.
  [[nodiscard]] Result<DataTypePtr> bitfield(const DataTypePtr& base, int bit_size, int bit_offset);
  /// StructureDataType.insertBitFieldAt.
  [[nodiscard]] Result<void> insert_bitfield_at(DataType& s, int byte_offset, int byte_width, int bit_offset, const DataTypePtr& base, int bit_size,
                                                       const std::optional<std::string>& name, const std::optional<std::string>& comment);
  /// Composite.add (a union's or a structure's).
  [[nodiscard]] Result<void> add(DataType& c, DataTypePtr type, int length, const std::optional<std::string>& name, const std::optional<std::string>& comment);
  /// Composite.addBitField.
  [[nodiscard]] Result<void> add_bitfield(DataType& c, const DataTypePtr& base, int bit_size, const std::optional<std::string>& name,
                                                 const std::optional<std::string>& comment);
  /// setToDefaultPacking, and the repack it does.
  void set_default_packing(DataType& c);
  /// setPackingEnabled: default packing, or none.
  void set_packing_enabled(DataType& c, bool enabled);
  /// StructureDB's and UnionDB's delete(Set<Integer>): one given is delete(ordinal); more go at
  /// once, a structure's undefined bytes among them.
  [[nodiscard]] Result<void> delete_components(DataType& c, const std::vector<int>& ordinals);
  /// Structure.insertBitField(ordinal, byteWidth, bitOffset, ...): at the offset of the component
  /// of that ordinal when not packed (insertBitFieldAt), else a bit-field inserted there; and
  /// Union.insertBitField(ordinal, ...), which takes no width or offset.
  [[nodiscard]] Result<void> insert_bitfield(DataType& c, int ordinal, int byte_width, int bit_offset, const DataTypePtr& base, int bit_size,
                                             const std::optional<std::string>& name, const std::optional<std::string>& comment);
  /// StructureDB.setLength: shorter takes away the components from there on, longer adds undefined
  /// bytes; nothing for a packed one.
  [[nodiscard]] Result<void> set_length(DataType& s, int length);
  /// Composite.copy(dtm): a new one of the same name with the same components.
  [[nodiscard]] Result<DataTypePtr> copy(const DataType& c);
  /// StructureDataType.replaceWith: another structure's packing, alignment and components taken
  /// in place, the structure keeping its name.
  [[nodiscard]] Result<void> replace_with(DataType& s, const DataType& other);
  /// StructureDB's and UnionDB's dataTypeReplaced on the stored composite `self` (as `c`): its
  /// members of `old_id` take `replacement`, or DEFAULT or undefined1 where it can't be one; its
  /// bit-fields based on it take it where it's a base that fits. Whether anything changed.
  [[nodiscard]] Result<bool> data_type_replaced(DataType& c, std::int64_t self, std::int64_t old_id, const DataTypePtr& replacement);
  /// DWARFDataTypeConflictHandler.INSTANCE.resolveConflict(added, existing) == USE_EXISTING.
  [[nodiscard]] Result<bool> dwarf_conflict_uses_existing(const DataTypePtr& added, const DataTypePtr& existing);
  /// getComponentsContaining, getComponentContaining and getComponentAt of a structure: an
  /// undefined one where Java makes one up.
  [[nodiscard]] std::vector<Component> components_containing(const DataType& s, int offset);
  [[nodiscard]] std::optional<Component> component_containing(const DataType& s, int offset);
  [[nodiscard]] std::optional<Component> component_at(const DataType& s, int offset);
  /// getComponent(ordinal) of a structure: an undefined byte's where none is defined.
  [[nodiscard]] std::optional<Component> component(const DataType& s, int ordinal);
  /// DataTypeImpl.setDescription and DWARFUtil.appendDescription.
  static void append_description(DataType& t, const std::string& text, std::string_view separator);

  // Enums.
  /// EnumDataType.add.
  [[nodiscard]] Result<void> add_value(DataType& e, const std::string& name, std::int64_t value, const std::optional<std::string>& comment = std::nullopt);
  /// Enum.getValue: none for a name it hasn't.
  [[nodiscard]] static std::optional<std::int64_t> value_of(const DataType& e, const std::string& name);

  // Function definitions.
  /// setReturnType: ParameterDefinitionImpl.validateDataType of it, void allowed.
  [[nodiscard]] Result<void> set_return(DataType& f, const DataTypePtr& type);
  /// new ParameterDefinitionImpl(name, type, comment): its type validated.
  [[nodiscard]] Result<DataType::Parameter> parameter(std::optional<std::string> name, const DataTypePtr& type, std::optional<std::string> comment);
  /// setArguments: each type cloned into the program.
  void set_arguments(DataType& f, std::vector<DataType::Parameter> params);

  /// Lets go of what this has made and viewed: the graphs of types are cut so their cycles free.
  /// Nothing made before may be used after.
  void release();
  /// The views of stored types go stale after any change. By default they're kept whole until
  /// release(); with `cut`, each lot is cut when the next is made (its types keep their ids, names
  /// and kinds, not what they hold), for a caller that reads a stored type again by its id before
  /// looking inside it and makes too many changes to keep every lot.
  void cut_stale_views(bool cut) { cut_stale_ = cut; }
  /// With `drop`, each lot of views is let go when the next is made rather than kept to the end:
  /// what a caller still holds stays whole (they're shared), the rest goes; views of types that
  /// refer back to themselves, which their cycles keep, are cut at release(). For a caller that
  /// makes many changes and holds few views across them.
  void drop_stale_views(bool drop) { drop_stale_ = drop; }
  /// Views made before this go stale: for a change made through the Editor rather than here.
  void forget_views() { reset_views(); }
  /// With `shallow`, stored() and resolve() give a stored type's own records (a composite without
  /// its components, a function definition without its return and parameters), and whole() the
  /// rest: for a caller that reads many stored types and few of their members.
  void shallow_views(bool shallow);
  /// A stored type with all it holds, whatever shallow_views says.
  [[nodiscard]] Result<DataTypePtr> whole(std::int64_t id);

 private:
  [[nodiscard]] DataTypePtr made(DataType::Kind kind, Path category, std::string name);
  /// The stored type of that name in the category (named, built-in, pointer or array).
  [[nodiscard]] std::optional<std::int64_t> find_id(std::int64_t category, std::string_view name, int depth);
  [[nodiscard]] Result<DataTypePtr> validate_component(const DataType& c, const DataTypePtr& type);
  [[nodiscard]] Result<void> check_ancestry(const DataType& c, const DataTypePtr& type);
  [[nodiscard]] Result<int> preferred_length(const DataType& c, const DataType& type, int length, int max_length = -1);
  [[nodiscard]] Result<DataTypePtr> checked_parameter_type(const DataTypePtr& type, bool void_ok);
  void shift(DataType& s, std::size_t index, int delta_ordinal, int delta_offset);
  void delete_with_shift(DataType& s, std::size_t index, bool no_offset_shift);
  void set_min_alignment(DataType& c, int alignment);
  void set_packing(DataType& c, int packing);
  /// UnionDB.adjustBitField: a bit-field as a union holds it.
  [[nodiscard]] DataTypePtr union_bitfield(const DataTypePtr& type);
  void repack(DataType& c);
  void repack_structure(DataType& s);
  void repack_union(DataType& u);
  [[nodiscard]] int non_packed_alignment(const DataType& c) const;
  [[nodiscard]] Component undefined_component(const DataType& s, int offset, int missing_index);
  [[nodiscard]] Result<std::optional<std::size_t>> replace_components(DataType& s, std::vector<Component> replaced, DataTypePtr type, int offset, int length,
                                                                      const std::optional<std::string>& name, const std::optional<std::string>& comment);
  [[nodiscard]] Result<std::size_t> add_to_structure(DataType& s, DataTypePtr type, int length, const std::optional<std::string>& name,
                                                     const std::optional<std::string>& comment, bool pack);
  [[nodiscard]] Result<std::size_t> add_to_union(DataType& u, DataTypePtr type, int length, const std::optional<std::string>& name,
                                                 const std::optional<std::string>& comment);
  void reset_views();

  // DataTypeImpl's parents (addParent, removeParent, where Java's kinds call them) and what they
  // are told: a structure or union made here tells the composites, arrays and typedefs made here
  // that hold it when its size or alignment changes (notifySizeChanged, notifyAlignmentChanged),
  // and they follow (dataTypeSizeChanged, dataTypeAlignmentChanged). DWARF's member that refers
  // back to its holder is added while still empty and grows as it's filled in.
  void add_parent(const DataTypePtr& child, DataType& parent);
  void remove_parent(const DataTypePtr& child, const DataType& parent);
  void notify_size_changed(const DataType& t);
  void notify_alignment_changed(const DataType& t);
  void size_changed(DataType& parent, const DataType& child);
  void alignment_changed(DataType& parent, const DataType& child);
  /// repack(true): repacked, then the parents told of a new length, else of a new alignment;
  /// whether either changed (a union's repack(true)).
  bool repack_notify(DataType& c);
  /// StructureDataType.consumeBytesAfter: the undefined bytes after a component taken into it, the
  /// last one growing the structure; how many it took.
  int consume_bytes_after(DataType& s, std::size_t index, int bytes);

  Editor& e_;
  /// Each type's parents in the order they were added, a parent once for each time it was.
  std::unordered_map<const DataType*, std::vector<DataType*>> parents_;
  std::unique_ptr<detail::Resolver> views_;
  std::vector<std::unique_ptr<detail::Resolver>> old_views_;  ///< views given out before a change
  std::vector<DataTypePtr> made_;                             ///< what this made, to cut at release
  /// drop_stale_views: the views of the lots let go, to cut at release those a cycle still keeps.
  std::vector<std::weak_ptr<DataType>> dropped_;
  std::size_t prune_dropped_at_ = 4096;
  bool cut_stale_ = false;
  bool drop_stale_ = false;
  bool shallow_ = false;
  std::unique_ptr<detail::Resolver> whole_;  ///< shallow_views: whole() views, kept as views_ are
};

}  // namespace geryon::edit
