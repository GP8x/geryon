#pragma once

#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::changeset {

/// Organize: Ghidra's Modularize By (ProgramTreeModularizationPlugin's Subroutine,
/// Dominance and Complexity Depth) and Geryon's own ways to divide a program into folders and
/// fragments. It writes into a new tree by default ("By Dominance"), or in place under a tree's
/// node as Ghidra does; folders don't carry child counts unless asked.
enum class OrganizeKind {
  Subroutine,       ///< ModuleAlgorithmCmd: each subroutine, split by a partitioning model
  Dominance,        ///< DominanceModularizationCmd: by the call graph's dominator tree
  ComplexityDepth,  ///< ComplexityDepthModularizationCmd: "Level 0…n" by longest call path
  SourceFile,       ///< a folder per source file (the Source Map), a fragment per function
  Namespace,        ///< a folder per namespace or class, a fragment per function
  Library,          ///< thunks to externals, a folder per library
  Tag,              ///< a folder per function tag, a fragment per function
};

/// Its name in commands and the CLI ("subroutine", "dominance", "complexity_depth", "source_file",
/// "namespace", "library", "tag"), and back.
[[nodiscard]] std::string_view organize_kind_name(OrganizeKind kind);
[[nodiscard]] std::optional<OrganizeKind> organize_kind_named(std::string_view name);
/// The tree Organize makes by default: "By Dominance" and so on.
[[nodiscard]] std::string organize_tree_name(OrganizeKind kind, std::string_view model = {});

struct OrganizeOptions {
  OrganizeKind kind = OrganizeKind::Dominance;
  /// Subroutine: the partitioning model ("Isolated Entry", "Overlapped Code", "Partitioned Code";
  /// none for the Multiple Entry model, which splits nothing).
  std::string model;
  /// Only these addresses (a node's, or the selection when asked); none for all of memory.
  std::optional<program::AddressSet> within;
  /// A new tree of this name (none: organize_tree_name's), or, with `in_place`, the tree written
  /// into under the module `into` (none for its root).
  std::optional<std::string> tree;
  bool in_place = false;
  std::optional<std::string> into;
  /// Ghidra's "name   [N]" folder names (AbstractModularizationCmd.cleanTree's).
  bool counts_in_names = false;
};

/// What Organize found: a folder (no addresses of its own) or a fragment, with its children.
struct OrganizeNode {
  std::string name;
  bool fragment = false;
  program::AddressSet set;
  std::vector<OrganizeNode> children;
};

/// The folders and fragments, from the listing as it is; `stop` is asked between blocks.
[[nodiscard]] Result<std::vector<OrganizeNode>> organize(listing::ListingModel& model, const OrganizeOptions& options,
                                                         const std::function<bool()>& stop = {});

/// The ChangeSet that writes them: tree_create for a new tree, then module_create,
/// fragment_create and fragment_move_into in order, names made unique in the tree with "(n)",
/// and the fragments the moves leave empty removed (cleanEmpty).
[[nodiscard]] Result<ChangeSet> organize_changeset(listing::ListingModel& model, const OrganizeOptions& options,
                                                   const std::vector<OrganizeNode>& nodes);

/// ModuleSortPlugin's Sort, Geryon's way: a module's children (and theirs, each module once)
/// put in order by their lowest address (folders by their fragments'; empty ones after, by name),
/// by name, or by name with numbers as numbers ("natural"), as group_move items for what moves.
enum class SortBy { Address, Name, Natural };
[[nodiscard]] std::optional<SortBy> sort_by_named(std::string_view name);
[[nodiscard]] Result<ChangeSet> sort_changeset(const listing::ListingModel& model, const std::string& tree, const std::string& module_path, SortBy by);

/// AutoRenamePlugin's Auto Rename: each fragment named after the primary symbol at its lowest
/// address. With `prefer_function`, a default label (LAB_…, DAT_…) in a function gives way to
/// the function's name. A name already taken is left out when several are renamed, as Ghidra's
/// RenameCmd ignores it; for one it's refused.
[[nodiscard]] Result<ChangeSet> auto_rename_changeset(const listing::ListingModel& model, const std::string& tree, const std::vector<std::string>& fragments,
                                                      bool prefer_function);

}  // namespace geryon::changeset
