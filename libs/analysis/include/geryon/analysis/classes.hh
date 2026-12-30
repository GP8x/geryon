#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::listing {
class ListingModel;
}
namespace geryon::edit {
class Editor;
}

namespace geryon::analysis {

class Manager;

/// C++ Class Recovery: RecoverClassesFromRTTIScript's job, Geryon's way. A run writes what the
/// script writes (under the overwrite policy) and, kept in the program as all Geryon learns is, a
/// record of each class and of each function's role, which the Classes view reads back.

/// Which classes a run takes. The script's own run passes over a class whose folder in
/// /ClassDataTypes is already there.
enum class ClassScope {
  All,           ///< every class the RTTI names
  NotRecovered,  ///< the hierarchies none of whose classes has a class structure yet
  Hierarchy,     ///< one class's connected hierarchy: its ancestors, descendants and their relatives
};

/// What a run does. Each is the script's, on by default.
struct ClassRecoveryOptions {
  bool fixup = true;                 ///< FIXUP_PROGRAM: functions made where code outside any refers to a vftable
  bool data_members = true;          ///< the members the decompiler shows, in the class structures
  bool commit_signatures = true;     ///< constructors' and destructors' signatures from the decompiler
  bool thiscalls = true;             ///< MAKE_VFUNCTIONS_THISCALLS
  bool bookmarks = true;             ///< BOOKMARK_FOUND_FUNCTIONS
  bool short_template_names = true;  ///< USE_SHORT_TEMPLATE_NAMES_IN_STRUCTURE_FIELDS
  /// Beyond Ghidra: the Itanium ABI's virtual inheritance laid out (each vftable by the
  /// subobject it's the vptr of, a complete-object structure). Off, as Ghidra's script.
  bool virtual_inheritance = true;
  /// Beyond Ghidra: a class whose base is a library's (std::runtime_error from libstdc++)
  /// kept, the base a class with a stand-in structure. Off, as Ghidra's script: both left out.
  bool library_bases = true;
  ClassScope scope = ClassScope::All;
  std::int64_t hierarchy_of = 0;  ///< ClassScope::Hierarchy: a class namespace's symbol id
  std::string trace_file;         ///< where the class model goes as JSON lines (the oracle's trace)
};

/// A function's role in a class, the step that gave it and why.
struct ClassRole {
  program::Address function;
  std::string role;    ///< "constructor", "destructor", "inlined constructor", "inlined destructor", "deleting destructor", ...
  std::string step;    ///< the step, as the oracle's trace names it ("06-processRegularConstructorsAndDestructorsUsingCallOrder")
  std::string reason;  ///< one line
  std::vector<program::Address> links;  ///< what the reason speaks of: the vftables it writes, the functions it calls
  /// The Itanium ABI's constructor or destructor variants the function's mangled names give, by
  /// their codes ("C1", "C2", "D0", "C1 C2" where one function is both; a thunk's "Tv:D1",
  /// "Th:D0"), empty where none does (a stripped program, MSVC's).
  std::string variant;
};

/// One of a class's vftables and its slots.
struct ClassVftable {
  program::Address address;
  std::string structure;  ///< its structure's path, empty for none
  std::vector<std::optional<program::Address>> slots;  ///< none for a null slot
};

/// A recovered class, as a run ends with it or as the program's record of it reads now.
struct ClassInfo {
  std::int64_t ns = 0;   ///< the class namespace's symbol id
  std::string name;      ///< as the namespace names it now
  std::string path;      ///< its namespace path, "::" between
  std::optional<program::Address> descriptor;  ///< its RTTI, which keys its record: MSVC's Class Hierarchy Descriptor, the Itanium ABI's typeinfo
  std::string structure;  ///< the class structure's path, empty for none
  std::vector<std::int64_t> parents;  ///< the parents' namespaces, in RTTI's order
  std::vector<bool> virtual_parents;  ///< by parent: a virtual base
  bool single_inheritance = false;
  bool multiple_inheritance = false;
  bool virtual_inheritance = false;
  std::vector<ClassVftable> vftables;
  std::vector<ClassRole> roles;
};

/// What a run ended with.
struct ClassRecoveryResult {
  std::vector<ClassInfo> classes;
  std::vector<program::Address> made_functions;  ///< the fixup's
  std::vector<std::string> warnings;
};

/// The property maps the records go in: a class's JSON at its descriptor, a function's roles
/// at its entry.
inline constexpr std::string_view kClassRecordMap = "Geryon Classes";
inline constexpr std::string_view kClassRoleMap = "Geryon Class Roles";

/// A run, as one step of the manager's (the command undoes it for review and redoes it to apply).
/// An error where the program isn't one the recovery reads (no RTTI, not an MSVC-ABI PE).
[[nodiscard]] Result<ClassRecoveryResult> recover_classes(Manager& manager, const ClassRecoveryOptions& options = {});

/// The classes the program keeps records of (earlier runs'), named as they are now. A record whose
/// namespace is gone is left out.
[[nodiscard]] std::vector<ClassInfo> stored_classes(const listing::ListingModel& model);

/// The result's addresses moved onto another program's spaces, by name. A run on a program of its
/// own (as the window's analysis runs are) ends with addresses into that program's spaces, which
/// go with it; a space `onto` hasn't leaves the address invalid.
void rebase(ClassRecoveryResult& result, const program::AddressFactory& onto);

/// The roles' names, for the view: "deleting destructor" -> "Deleting destructor".
[[nodiscard]] std::string role_title(std::string_view role);

/// Live vtable sync: where a virtual function sits, and the overrides below it.
struct SlotSync {
  program::Address function;
  struct Slot {
    std::int64_t ns = 0;  ///< the class whose vftable it is
    std::string class_path;
    program::Address vftable;
    int index = 0;                ///< from 1
    std::int64_t definition = 0;  ///< the slot's function definition; 0 for none
    std::string definition_path;
  };
  std::vector<Slot> slots;
  std::vector<program::Address> overrides;  ///< the same slots' functions in the classes below
};
/// From the records: none where the function is in no recovered vftable.
[[nodiscard]] std::optional<SlotSync> slot_sync(const listing::ListingModel& model, program::Address function);
/// The functions in the slots this function definition is the definition of.
[[nodiscard]] std::vector<program::Address> definition_functions(const listing::ListingModel& model, std::int64_t definition);
/// In a step: each slot's definition made the function's signature as it is (its `this` a void *,
/// as the recovery makes them), as Ghidra's ApplyClassFunctionSignatureUpdatesScript does; with
/// `overrides`, the signature applied to the overrides too, each keeping its convention and name.
[[nodiscard]] Result<void> sync_slots(edit::Editor& editor, const listing::ListingModel& model, const SlotSync& sync, bool overrides);
/// In a step: the definition applied to the functions, each keeping its convention and name
/// (ApplyClassFunctionDefinitionUpdatesScript).
[[nodiscard]] Result<void> apply_definition(edit::Editor& editor, const listing::ListingModel& model, std::int64_t definition,
                                            const std::vector<program::Address>& functions);

/// The C++ header export: what it's called and what it says.
struct ClassHeaderOptions {
  std::string guard;                   ///< its include guard (a file name will do); none: GERYON_CLASSES_HPP
  std::string outer_namespace = "classes";  ///< what the classes' own namespaces go in, apart from the C types' names
  bool addresses = true;               ///< each function's address and each member's offset, in comments
};

/// The classes as a C++ header that compiles: the C types they use first, as Export C
/// Header's compilable header writes them (as C++ takes it); then each class, its ancestors
/// first, in its namespaces: its bases (virtual ones marked), its constructors and destructor,
/// its virtual methods in slot order with their definitions' signatures, and its own members.
/// `classes` are class namespaces (none: every class with a record), their ancestors added.
[[nodiscard]] Result<std::string> class_header(edit::Editor& editor, const listing::ListingModel& model, const std::vector<std::int64_t>& classes,
                                               const ClassHeaderOptions& options = {});

}  // namespace geryon::analysis
