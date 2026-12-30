#pragma once

// DWARFProgram: a program's DWARF as the importer sees it (its DIEs, register mappings, the
// evaluator's context, the import options) and the names DWARFProgram.getName gives what the DIEs
// describe (DWARFName, NamespacePath).

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "dies.hh"
#include "evaluator.hh"
#include "register_mappings.hh"
#include "sections.hh"

namespace geryon::analysis::dwarf {

/// DWARFImportOptions, as the analyzer's options set them.
struct ImportOptions {
  bool import_data_types = true;
  bool import_functions = true;
  bool output_source_info = false;    ///< DW_AT_decl_file and line as comments ("Output Source Info")
  bool output_die_info = false;       ///< "Output DWARF DIE Info"
  bool output_lexical_block_comments = false;
  bool output_inline_function_comments = false;
  bool create_function_signatures = true;
  bool try_pack_structs = true;
  bool import_local_variables = true;
  bool ignore_parameter_storage = false;
  std::string default_calling_convention;  ///< "" for none
  std::int64_t max_source_map_entry_length = 2000;
  bool copy_external_debug_file_symbols = true;
  std::string charset;  ///< "" for UTF-8
  bool show_variable_storage_info = false;
  bool import_source_line_info = true;
  std::string macro_enums = "IGNORE_COMMAND_LINE";  ///< MacroEnumSetting: NONE, IGNORE_COMMAND_LINE or ALL
  // Fixed in Ghidra 12.2 (not options).
  bool elide_typedefs_with_same_name = true;
  bool copy_rename_anon_types = true;
  bool organize_types_by_source_file = true;
  bool special_case_sized_base_types = true;
  bool use_bookmarks = true;
  bool use_static_stack_frame_register_value = true;
};

/// SymbolType, as far as DWARF names use it.
enum class SymbolKind : std::uint8_t { None, Namespace, Class, Function, Parameter, LocalVariable };
[[nodiscard]] SymbolKind symbol_kind_of(Tag tag);

/// NamespacePath's parts (below its root) and DWARFName.
struct DwarfName {
  struct Part {
    std::string name;
    SymbolKind kind = SymbolKind::Namespace;
    bool operator==(const Part&) const = default;
  };
  std::shared_ptr<const DwarfName> parent;  ///< none for a root
  std::vector<std::string> category;         ///< organizationalCategoryPath, from the root
  std::vector<Part> path;
  std::optional<std::string> original;  ///< none for an anonymous one

  [[nodiscard]] bool root() const { return parent == nullptr; }
  [[nodiscard]] std::string name() const { return path.empty() ? std::string() : path.back().name; }
  [[nodiscard]] SymbolKind kind() const { return path.empty() ? SymbolKind::Namespace : path.back().kind; }
  [[nodiscard]] bool anonymous() const { return !original.has_value(); }
  /// isNameModified.
  [[nodiscard]] bool name_modified() const { return !original || *original != name(); }
  /// asCategoryPath: the organizational category, then the namespace parts.
  [[nodiscard]] std::vector<std::string> category_path() const;
  [[nodiscard]] std::vector<std::string> parent_category_path() const { return parent->category_path(); }
  /// NamespacePath.asFormattedString: the parts joined by "::".
  [[nodiscard]] std::string formatted() const;
  [[nodiscard]] bool operator==(const DwarfName& other) const;
};
using NamePtr = std::shared_ptr<const DwarfName>;

/// DWARFName.createRoot.
[[nodiscard]] NamePtr root_name(std::vector<std::string> category);
/// createChild: `name` with its invalid characters replaced (NamespacePath.create).
[[nodiscard]] NamePtr child_name(const NamePtr& parent, std::optional<std::string> original, const std::string& name, SymbolKind kind, const compat::Profile& profile);

/// DWARFUtil.parseMangledNestings: the [length]name runs after a "_ZN" (or a leading "N"). A JavaRuntimeError
/// where Java's own loop fails (a name that ends in digits).
[[nodiscard]] std::vector<std::string> parse_mangled_nestings(const std::string& s);

class DwarfProgram {
 public:
  DwarfProgram(const program::Program& program, ImportOptions options, SectionSet sections);
  DwarfProgram(const DwarfProgram&) = delete;
  DwarfProgram& operator=(const DwarfProgram&) = delete;

  /// init: the DIEs read and indexed (Dies::init's errors).
  void init();

  [[nodiscard]] const program::Program& program() const { return *program_; }
  [[nodiscard]] const ImportOptions& options() const { return options_; }
  [[nodiscard]] Dies& dies() { return *dies_; }
  /// getRegisterMappings: none where the language has no mapping file.
  [[nodiscard]] const RegisterMappings* mappings() const { return mappings_ ? &*mappings_ : nullptr; }
  [[nodiscard]] const std::optional<std::string>& mapping_error() const { return mapping_error_; }
  [[nodiscard]] EvaluatorContext evaluator_context(const CompUnit& unit);

  /// setProgramBaseAddressFixup: the fixup, and whether address 0 is a tombstone.
  void set_base_fixup(std::int64_t fixup);
  [[nodiscard]] std::int64_t base_fixup() const { return base_fixup_; }
  [[nodiscard]] program::Address code_address(std::int64_t offset) const;
  [[nodiscard]] program::Address data_address(std::int64_t offset) const { return code_address(offset); }

  /// DIEAggregate.parseInt, parseUnsignedLong and parseDataMemberOffset: a number, or an expression
  /// evaluated. IoError (DwarfError) or ExpressionError where they can't.
  [[nodiscard]] int parse_int(const Aggregate& a, Attribute id, int fallback);
  [[nodiscard]] std::int64_t parse_unsigned_long(const Aggregate& a, Attribute id, std::int64_t fallback);
  [[nodiscard]] int parse_data_member_offset(const Aggregate& a, Attribute id, int fallback);

  /// getEntryName: DW_AT_name, else the linkage name.
  [[nodiscard]] std::optional<std::string> entry_name(const Aggregate& a);
  /// getName: the aggregate's DWARFName, under /DWARF/_UNCATEGORIZED_.
  [[nodiscard]] NamePtr name_of(const Aggregate& a);
  [[nodiscard]] const NamePtr& root() const { return root_; }
  [[nodiscard]] const NamePtr& uncategorized_root() const { return uncategorized_; }

 private:
  NamePtr dwarf_name(const Aggregate& a, const NamePtr& local_root);
  std::string anon_base_type_name(const Aggregate& a);
  std::string lexical_block_name(const Die& die);
  std::string referring_member_names(const std::vector<const Aggregate*>& members);
  std::string struct_fingerprint(const Aggregate& a);
  std::optional<std::string> anon_name_from_parent(const Aggregate& a);
  std::string safe_length(std::string s) const;

  const program::Program* program_;
  ImportOptions options_;
  SectionSet sections_;
  std::unique_ptr<Dies> dies_;
  std::optional<RegisterMappings> mappings_;
  std::optional<std::string> mapping_error_;
  std::int64_t base_fixup_ = 0;
  NamePtr root_, uncategorized_;
  std::unordered_map<std::uint64_t, NamePtr> names_;  ///< dniCache, unbounded
};

}  // namespace geryon::analysis::dwarf
