#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace geryon::compat {

struct IdEntry {
  std::string_view name;
  int id;
};

struct CodePointRange {
  std::int32_t first;
  std::int32_t last;
};

struct NameEntry {
  std::string_view name;
  std::string_view value;
};

/// One column of a table as a fresh database creates it.
struct ColumnLayout {
  std::string_view name;
  std::string_view type;  ///< Ghidra's Field class: "LongField", "StringField" …
  bool sparse;
  bool indexed;
};

/// A table's schema as a fresh database of this release creates it.
struct TableLayout {
  std::string_view name;
  int version;
  std::string_view key_type;  ///< Field class of the key
  std::string_view key_name;
  std::span<const ColumnLayout> columns;
};

/// A table a new program starts with, in the order ProgramDB makes them: a primary table, or an
/// index on one of its columns (which comes after it).
struct NewTable {
  std::string_view name;
  std::string_view indexed_column;  ///< empty for the table itself
};

struct SizeAlignment {
  int size;
  int alignment;
};

/// One field of a listing format row (FieldFactory in a FieldFormatModel): its name and its
/// place in the default format, in Ghidra's format units.
struct ListingField {
  std::string_view field;  ///< FieldFactory.getFieldName(): "Address", "Bytes", "XRef" …
  int x;
  int width;
  bool enabled;
};

struct ListingRow {
  std::span<const ListingField> fields;
};

/// A FieldFormatModel of the CodeBrowser's default formats: "Address Break", "Plate",
/// "Function", "Variable", "Instruction/Data", "Open Data", "Array".
struct ListingFormat {
  std::string_view name;
  std::span<const ListingRow> rows;
};

/// A listing option's default (ToolOptions): its OptionType name and value as text (custom
/// options as their saved-state XML).
struct ListingOption {
  std::string_view name;
  std::string_view type;
  std::string_view value;
};

/// A compiler spec's DataOrganization as Ghidra computes it (defaults plus the .cspec).
struct DataOrganization {
  bool big_endian;
  int pointer_size;
  int pointer_shift;
  bool signed_char;
  int char_size;
  int wchar_size;
  int short_size;
  int int_size;
  int long_size;
  int long_long_size;
  int float_size;
  int double_size;
  int long_double_size;
  int absolute_max_alignment;
  int machine_alignment;
  int default_alignment;
  int default_pointer_alignment;
  std::span<const SizeAlignment> size_alignment;
  bool bitfield_ms_convention;
  bool bitfield_type_alignment;
  int bitfield_zero_length_boundary;
  /// What DataOrganizationImpl.save writes of it ("dataOrg.…" -> value), for a new program.
  std::span<const NameEntry> stored;
};

/// A built-in data type: its Java class, name, category, default label prefix, and its
/// length and alignment under each of the profile's data organizations (measured).
struct BuiltinType {
  std::string_view class_name;
  std::string_view name;
  std::string_view category;
  std::string_view label_prefix;
  std::string_view kind;  ///< "builtin", or "typedef"/"pointer" for built-ins that are those
  std::string_view base;  ///< a typedef's base or a pointer's target path; empty for none
  std::span<const int> length;     ///< by organization index
  std::span<const int> alignment;  ///< by organization index
  /// How values render: the Java class whose getRepresentation the type inherits
  /// (AbstractIntegerDataType, AbstractStringDataType, Undefined4DataType …).
  std::string_view repr;
  int is_signed;      ///< integers and LEB128: 1 signed, 0 unsigned; -1 for others
  int format;         ///< integers: the default FormatSettingsDefinition choice (0 hex … 4 char); -1
  std::string_view charset;        ///< DataTypeWithCharset's default charset; empty for others
  std::string_view string_layout;  ///< AbstractStringDataType's StringLayoutEnum name; empty
  int array_string;   ///< ArrayStringable.hasStringValue by default: 1, 0; -1 when not stringable
  std::span<const int> aligned_length;  ///< getAlignedLength, by organization index
  int metatype;       ///< PcodeDataTypeManager.getMetatype (TYPE_INT 11, TYPE_FLOAT 7 …)
  bool zero_length;   ///< isZeroLength
  std::string_view abbrev_prefix;  ///< getDefaultAbbreviatedLabelPrefix ("s", "u"); empty for none
  std::string_view default_label;  ///< strings: the label when the value can't be read
  /// getMnemonic under each mnemonic style: default, assembly, then C, one per organization
  /// index (or a single one when every organization agrees).
  std::span<const std::string_view> mnemonic;
};

/// An AbstractIntegerDataType: the integers, the chars, the colors and BooleanDataType (whose
/// renderings are their own).
[[nodiscard]] inline bool is_integer(const BuiltinType& b) {
  return b.repr == "AbstractIntegerDataType" || b.repr == "AbstractColorDataType" || b.class_name == "ghidra.program.model.data.BooleanDataType";
}

/// What a release's decompiler offers, from its sources.
struct DecompilerOption {
  std::string_view name;
  std::string_view class_name;
  std::string_view doc;
  std::span<const std::string_view> params;  ///< "bool", "int" or "string", in order
};
struct DecompilerRule {
  std::string_view name;
  std::string_view class_name;
  std::string_view group;
  std::string_view pool;
  std::string_view doc;
};
struct DecompilerAction {
  std::string_view name;
  std::string_view class_name;
  std::string_view group;
  std::string_view doc;
};
struct DecompilerRoot {
  std::string_view name;
  std::span<const std::string_view> groups;
};

/// An ELF program header, section header or dynamic type (ElfProgramHeaderType …).
struct ElfType {
  int value;
  std::string_view name;
  std::string_view description;
  std::string_view value_type;  ///< a dynamic type's ElfDynamicValueType ("ADDRESS" …); empty otherwise
};

/// The type maps ElfHeader builds, by itself or with an extension, in their iteration order.
struct ElfTypeTables {
  std::string_view extension;  ///< the ElfExtension's class; empty for Ghidra's own
  std::span<const ElfType> program_header;
  std::span<const ElfType> section_header;
  std::span<const ElfType> dynamic;
  std::string_view data_type_suffix;  ///< getDataTypeSuffix; empty for none
};

struct ElfRelocationName {
  int value;
  std::string_view name;
};

/// A relocation handler's types, by value.
struct ElfRelocationNames {
  std::string_view handler;  ///< the ElfRelocationHandler's class
  std::span<const ElfRelocationName> types;
};

/// Everything Geryon knows about one supported Ghidra release. Generated from
/// compat/ghidra-<version>/ by tools/ghidra-compat/codegen.py; never hand-written.
struct Profile {
  std::string_view ghidra_version;
  std::string_view ghidra_revision;
  std::string_view ghidra_build_date;
  int java_min;
  int program_db_version;
  int program_upgrade_required_before;
  int data_type_archive_db_version;
  int data_type_manager_db_version;  ///< DataTypeManagerDB.DB_VERSION, its "DB Version" record
  int sla_format_version;
  int sla_file_count;
  std::span<const IdEntry> element_ids;    ///< decompiler marshal ElementId
  std::span<const IdEntry> attribute_ids;  ///< decompiler marshal AttributeId
  std::span<const IdEntry> builtin_type_ids;  ///< BuiltInDataTypeManager's ids, by decompiler name
  std::span<const CodePointRange> symbol_name_invalid;  ///< SymbolUtilities.isInvalidCodePoint
  std::span<const IdEntry> source_types;   ///< SourceType name -> storage id
  std::span<const IdEntry> comment_types;  ///< CommentType name -> stored ordinal
  std::span<const IdEntry> option_types;   ///< OptionType name -> stored ordinal ("STRING_TYPE" …)
  std::span<const IdEntry> relocation_status;  ///< Relocation.Status name -> stored value ("APPLIED" …)
  std::span<const IdEntry> symbol_types;   ///< SymbolType name -> id
  std::span<const NameEntry> symbol_type_display;  ///< SymbolType name -> toString() ("Label" …)
  std::span<const IdEntry> ref_types;      ///< RefType name -> stored value
  std::span<const IdEntry> program_tables; ///< table name -> schema version (fresh program)
  std::span<const IdEntry> archive_tables; ///< table name -> schema version (fresh archive)
  std::span<const TableLayout> program_layouts;  ///< fresh program tables, sorted by name
  std::span<const TableLayout> archive_layouts;  ///< fresh project data type archive, sorted by name
  std::span<const TableLayout> file_archive_layouts;  ///< fresh standalone .gdt, sorted by name
  std::span<const NewTable> new_program_tables;  ///< what `new ProgramDB` makes, in its order
  /// What FileDataTypeManager.createFileArchive makes, in its order; empty where unmeasured.
  std::span<const NewTable> new_file_archive_tables;
  /// What a new DataTypeArchiveDB (a project archive) makes, in its order.
  std::span<const NewTable> new_project_archive_tables;
  TableLayout metadata_layout;  ///< the table every save rewrites (MetadataManager)
  std::span<const DataOrganization> organizations;
  std::span<const IdEntry> compiler_organizations;  ///< "language/compiler spec" -> organization index
  std::span<const BuiltinType> builtins;  ///< sorted by class name
  std::span<const std::string_view> languages;  ///< language ids (sorted)
  std::span<const std::string_view> analyzers;  ///< analyzer names (sorted)
  std::span<const IdEntry> analyzer_priorities;  ///< by name: AnalysisPriority, what order they run in
  std::span<const NameEntry> loaders;  ///< loader display name -> class name (analyzeHeadless -loader)
  std::span<const ListingFormat> listing_formats;  ///< the CodeBrowser's default formats
  std::span<const ListingOption> listing_display_options;  ///< "Listing Display" defaults, by name
  std::span<const ListingOption> listing_field_options;    ///< "Listing Fields" defaults, by name
  std::span<const DecompilerOption> decompiler_options;
  std::span<const DecompilerRule> decompiler_rules;
  std::span<const DecompilerAction> decompiler_actions;
  std::span<const DecompilerRoot> decompiler_roots;
  ElfTypeTables elf_default;
  std::span<const ElfTypeTables> elf_extensions;      ///< in ClassSearcher's order
  std::span<const ElfRelocationNames> elf_relocations;  ///< in ClassSearcher's order

  [[nodiscard]] static std::optional<int> lookup(std::span<const IdEntry> table, std::string_view name);
  /// DataOrganizationImpl.getDefaultOrganization(), the built-in manager's: its index in
  /// organizations, if one of them is it.
  [[nodiscard]] std::optional<std::size_t> default_organization() const;
  /// SymbolUtilities.isInvalidCodePoint.
  [[nodiscard]] bool invalid_symbol_code_point(char32_t cp) const;
  /// SymbolUtilities.replaceInvalidChars(text, true): each invalid code point of UTF-8 text an
  /// underscore.
  [[nodiscard]] std::string replace_invalid_symbol_chars(std::string_view utf8) const;
};

/// All supported releases, oldest first. Never empty.
/// The class a stored built-in type's class name stands for now: ClassTranslator's renames
/// (CharDataType's "ghidra.program.model.data.AsciiDataType", the Pointer and Undefined classes
/// without "DataType" and the like), else the name itself.
[[nodiscard]] std::string_view translated_class(std::string_view stored);

[[nodiscard]] std::span<const Profile> profiles();

/// The profile for a Ghidra version: an exact match, else the profile for the same
/// major.minor (patch releases share a profile until one of their own is added).
[[nodiscard]] const Profile* find_profile(std::string_view ghidra_version);

/// The oldest supported release (Ghidra 12.2).
[[nodiscard]] const Profile& minimum_profile();
[[nodiscard]] const Profile& newest_profile();

}  // namespace geryon::compat
