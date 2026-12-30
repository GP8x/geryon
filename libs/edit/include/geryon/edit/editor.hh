#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <unordered_map>
#include <memory>
#include <optional>
#include <span>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <variant>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/writer.hh"
#include "geryon/decomp/inject.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/edit/overwrite.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/types.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/dynamic_types.hh"
#include "geryon/program/context_flow.hh"
#include "geryon/program/references.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/pending_bytes.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/language_change.hh"
#include "geryon/program/program.hh"
#include "geryon/program/prototype.hh"

namespace geryon::edit {

class SyncIndex;

namespace detail {
class Disassembler;
class Resolver;
class RangeMap;
}
class TypeMaker;
struct ArchiveArchitecture;

/// What a function's body overlapping another's fails with (OverlappingFunctionException), which
/// CreateFunctionCmd tries once more.
/// OverlappingFunctionException's messages: FunctionManagerDB.createFunction's, for a body that
/// overlaps another namespace, and FunctionDB.setBody's, with the range of another's it reaches.
[[nodiscard]] std::string overlapping_function(program::Address entry);
[[nodiscard]] std::string overlapping_function(program::Address entry, program::Address first, program::Address last);
/// Whether an error is an OverlappingFunctionException (what CreateFunctionCmd.applyTo tries
/// again after, and CreateThunkFunctionCmd.applyTo turns into a failure).
[[nodiscard]] bool is_overlapping_function(const Error& error);
/// Whether an error is the AddressOutOfBoundsException addSourceMapEntry throws for a base outside
/// memory or a range across a gap in it (a RuntimeException, where its other refusals are
/// IllegalArgumentExceptions).
[[nodiscard]] bool is_address_out_of_bounds(const Error& error);

/// The kinds of comment, in the order of the Comments table's columns (CommentType).
enum class CommentKind { Eol = 0, Pre = 1, Post = 2, Plate = 3, Repeatable = 4 };

/// Changes a program as Ghidra's managers do, keeping its database as Ghidra would. Edits happen
/// inside step(), which is one step of undo, and which backs out whole if any of it fails.
///
/// An Editor reads what it needs from the database rather than from any view of the program, so
/// the rules live here once, for the GUI, scripts and the oracle alike. Afterwards changes() says
/// which records moved, for whatever keeps a view up to date. One thread at a time.
/// ClearOptions: all of it, unless turned off.
struct ClearOptions {
  bool instructions = true, data = true, symbols = true, comments = true, properties = true, functions = true, registers = true, equates = true;
  bool user_references = true, analysis_references = true, import_references = true, default_references = true, bookmarks = true;
};

/// How Disassembler.disassemble goes about it.
struct DisassembleOptions {
  const program::AddressSet* restricted = nullptr;      ///< nothing outside this, if given
  /// CodeManager's redisassembly mode (reDisassembleAllInstructions): each instruction takes the
  /// flags it had (by address), and its old DEFAULT memory references are kept where the new
  /// ones are the same, the rest deleted.
  const std::map<program::Address, int>* redisassembly = nullptr;
  bool follow = true;                                   ///< follows flows, not just falling through
  const program::AddressSet* repeat_ignored = nullptr;  ///< setRepeatPatternLimitIgnored
  bool low_bit_mode = false;                            ///< the start's in the mode its low bit says
  int repeat_limit = 16;                                ///< setRepeatPatternLimit; 0 or less for none
  /// What's set for addresses ahead, carried between starts as one Disassembler does.
  std::map<program::Address, program::ContextValue>* future = nullptr;
};

/// What Set Language's first half recorded of a program's code for its second
/// (CodeManager.reDisassembleAllInstructions): the code set, and each instruction's flags, by
/// space name, as the spaces are the new language's after it.
struct RecordedCode {
  struct Range {
    std::string space;
    std::uint64_t first = 0, last = 0;
  };
  std::vector<Range> ranges;
  std::map<std::pair<std::string, std::uint64_t>, int> flags;  ///< the non-zero ones
  std::uint64_t instructions = 0;
};

/// How a patch takes the code under it.
struct PatchOptions {
  enum class Code {
    /// The instructions it overlaps are cleared and disassembled again, on past its end until the
    /// code meets an instruction boundary (or what isn't code); data stays, with the new bytes.
    Redisassemble,
    /// AbstractSleighAssembler.patchProgram: what's in its range is cleared, and disassembled
    /// within the range alone.
    Assembler,
    /// Memory.setBytes: refused over an instruction.
    Refuse,
  };
  Code code = Code::Redisassemble;
  /// Kept in the Geryon Provenance map at the patch's start, about "patch".
  bool record = true;
  std::string source = "user";  ///< "user", "script", "ai" or "analysis"
  std::string note;
  /// An AI's patch: its model, client, run and reason, and whether it was reviewed.
  bool ai = false, reviewed = false;
  std::string model, client, run, reason;
};

/// What a patch did.
struct PatchResult {
  bool changed = false;               ///< false for bytes already there
  program::AddressSet cleared;        ///< the code taken off
  program::AddressSet disassembled;   ///< the code made
  program::Address record;            ///< where its record is, if it has one
};

/// A patch's step name: "Patch 00401000", and over an instruction what it was and becomes
/// ("Patch 00401000: JZ → JNZ").
[[nodiscard]] std::string patch_step_name(listing::ListingModel& model, program::Address at, std::span<const std::byte> bytes);

/// ApplyFunctionSignatureCmd's choices: RENAME_IF_DEFAULT or NO_CHANGE, and preserveCallingConvention.
struct SignatureOptions {
  bool rename_if_default = true;
  bool preserve_convention = false;
};

class Editor {
 public:
  /// Starts editing `program`, whose database is in the item directory `item_dir`. The program
  /// must outlive the Editor. `options` are for the database's store, not yet written to.
  [[nodiscard]] static Result<std::unique_ptr<Editor>> open(program::Program& program, std::filesystem::path item_dir,
                                                            const db::StoreOptions& options = {});
  /// Starts editing a data type archive: its types alone, as a StandAloneDataTypeManager
  /// edits them, the edits steps of undo as a program's are. `name` is the archive's (a file
  /// archive's file name without .gdt), `kind` File or Project. Only the type operations may be
  /// used on it: the rest read a program it doesn't have (the ChangeSet applier refuses them).
  /// A project archive's `item_dir` is its file's, which save writes the next version to (with
  /// the metadata DataTypeArchiveDB.getMetadata gives); a file archive saves with
  /// save_file_archive instead.
  [[nodiscard]] static Result<std::unique_ptr<Editor>> open_archive(std::shared_ptr<db::Store> store, std::string name, ArchiveKind kind,
                                                                    const compat::Profile& profile, const db::StoreOptions& options = {},
                                                                    std::filesystem::path item_dir = {});
  /// Whether this edits an archive rather than a program.
  [[nodiscard]] bool is_archive() const { return program_ == nullptr; }
  /// The program whose types these are; none for an archive.
  [[nodiscard]] const program::Program* program() const { return program_; }
  /// The manager whose types these are: its database's id (its UniversalID), its name and kind.
  [[nodiscard]] std::int64_t manager_id() const { return manager_id_; }
  [[nodiscard]] const std::string& manager_name() const;
  [[nodiscard]] ArchiveKind manager_kind() const { return program_ != nullptr ? ArchiveKind::Program : archive_kind_; }
  [[nodiscard]] const compat::Profile& profile() const { return *profile_; }
  /// The types as they are now: the program's (ProgramDataTypeManager) or the archive's.
  [[nodiscard]] const program::DataTypeManager& types();
  /// The stored type of that name in that category (from the root), as the store has it now: a
  /// step's writes so far included, which types() shows only as the step ends.
  [[nodiscard]] Result<std::optional<std::int64_t>> type_at_path(const std::vector<std::string>& category, const std::string& name);
  /// A composite as the store has it now, a step's writes so far included (what types() shows only
  /// as the step ends): its length and components by their own records.
  [[nodiscard]] Result<DataTypePtr> view_now(std::int64_t id);
  ~Editor();
  Editor(const Editor&) = delete;
  Editor& operator=(const Editor&) = delete;

  /// Who's writing, for the overwrite policy: what `row` doesn't allow stays as it is, and
  /// what's replaced is kept. No row is a person, who can replace anything.
  void set_writer(const OverwriteRow* row, std::string name) {
    writer_row_ = row;
    writer_name_ = std::move(name);
  }
  /// The writer's row, none for a person.
  [[nodiscard]] const OverwriteRow* writer_row() const { return writer_row_; }
  /// What's been replaced, and kept from being replaced, since this was last asked.
  /// FunctionChangeRecord: what's told of a function that analysis follows, while `changes` is set.
  struct FunctionChange {
    std::int64_t id = 0;
    bool signature = false;  ///< its parameters or return; otherwise a modifier
  };
  void collect_function_changes(std::vector<FunctionChange>* changes) { function_changes_ = changes; }
  [[nodiscard]] std::vector<Overwritten> take_overwritten() { return std::exchange(overwritten_, {}); }

  /// Runs `body` as one step of undo called `name`. On an error nothing it did stays; an exception
  /// (Java's RuntimeException) keeps what it did, committed, and goes on up. With `merge`, it joins
  /// the step before; changes() says what this one did.
  [[nodiscard]] Result<void> step(std::string name, const std::function<Result<void>()>& body, bool merge = false);
  /// While a group is open, every step is called `name`, each after the first that commits joining
  /// it: work done in steps of its own (a loader's, a command's) as one step of undo. Closing it
  /// (nullopt) goes back to steps of their own.
  void group_steps(std::optional<std::string> name) {
    group_ = std::move(name);
    group_committed_ = false;
  }

  [[nodiscard]] bool can_undo() const { return writer_->can_undo(); }
  /// Forgets every step undo and redo could take (clearUndo).
  void clear_history() { writer_->clear_history(); }
  [[nodiscard]] bool can_redo() const { return writer_->can_redo(); }
  [[nodiscard]] Result<bool> undo();
  [[nodiscard]] Result<bool> redo();
  /// Forgets the step just undone, so it can't be redone: one that failed part way, rolled back
  /// as Ghidra rolls back an aborted transaction.
  void discard_undone() {
    writer_->discard_redo();
    ids_after_undone_.clear();
  }
  /// How many steps have committed since it opened, merged ones included; a step that changed
  /// nothing doesn't count.
  [[nodiscard]] std::uint64_t commits() const { return commits_; }
  /// How many steps undo keeps (db.max_undos).
  void set_max_undos(int count) { writer_->set_max_undos(count); }
  [[nodiscard]] int max_undos() const { return writer_->max_undos(); }
  [[nodiscard]] std::vector<std::string> undo_names() const { return writer_->undo_names(); }
  [[nodiscard]] std::vector<std::string> redo_names() const { return writer_->redo_names(); }
  /// What the last step, undo, redo or recovery changed.
  [[nodiscard]] const db::Changes& changes() const { return writer_->changes(); }
  /// The step under way changes too many types to list (a header parse): an archive's reports
  /// that everything changed, as a recovery does; a program's names its type tables as changed
  /// without listing their records, and lists the rest. Nothing is read to list what isn't.
  void list_no_type_changes();

  [[nodiscard]] bool changed() const { return writer_->changed(); }
  /// How many steps of undo, or of redo, go back to what's saved; nothing if neither can.
  [[nodiscard]] std::optional<int> unsaved_steps() const { return writer_->unsaved_steps(); }
  /// Saves as the item's next version. Undo carries on across it.
  [[nodiscard]] Result<void> save(const db::SaveOptions& options);
  /// The two halves of save(), for a program with readers: the writing, which can be on another
  /// thread so long as nothing edits meanwhile, and then, on the program's thread, taking up what
  /// was written.
  [[nodiscard]] Result<void> write_version(const db::SaveOptions& options = {});
  /// Rewrites the Metadata table as every save does (ProgramDB.getMetadata), as part of the last
  /// step. write_version does it when anything changed.
  [[nodiscard]] Result<void> update_metadata();
  /// What it writes there (ProgramDB.getMetadata), of the program as it is now: key and value
  /// pairs, in order.
  [[nodiscard]] std::vector<std::pair<std::string, std::optional<std::string>>> metadata() const;
  void refresh();
  /// The item directory a save writes into: an import's program, loaded before its project file
  /// is made (Loaded.save), learns it at its first save.
  void set_item_dir(std::filesystem::path dir) { item_dir_ = std::move(dir); }
  [[nodiscard]] Result<void> write_recovery() { return writer_->write_recovery(item_dir_); }
  [[nodiscard]] bool can_recover() const { return writer_->can_recover(item_dir_); }
  /// Takes up the newest recovery snapshot. False if there's none.
  [[nodiscard]] Result<bool> recover();
  [[nodiscard]] db::Writer& writer() { return *writer_; }
  /// What can say how the program's instructions flow, for what follows from that in passing.
  void use_model(listing::ListingModel* model) { flow_model_ = model; }
  /// Goes on with another view of the same program, as analysis does on a thread of its own.
  /// `program` takes each commit from here on. What was read through the last view (the types,
  /// the calling conventions) is read again through this one: it points into the view it was
  /// read from, which may be gone by the time it's next wanted.
  void use_program(program::Program& program);
  /// Brings another view of the program up to `snapshot`, which holds `changes`.
  static void follow(program::Program& view, std::shared_ptr<const db::Database> snapshot, const db::Changes& changes);
  /// The latest commit.
  [[nodiscard]] Result<std::shared_ptr<const db::Database>> snapshot() { return writer_->database(); }

  // Symbols. These run inside step(). `source` is a SourceType storage id; `user_source()` is
  // what a person's edits carry.
  [[nodiscard]] int user_source() const { return user_source_; }
  [[nodiscard]] int analysis_source() const { return analysis_source_; }
  [[nodiscard]] int imported_source() const { return imported_source_; }
  [[nodiscard]] int default_source() const { return default_source_; }
  [[nodiscard]] int ai_source() const { return ai_source_; }
  /// SymbolTable.createLabel: gives the symbol's id. A label that exists comes back as it is, and
  /// a function still named by default takes the name instead.
  [[nodiscard]] Result<std::int64_t> create_label(program::Address address, std::string_view name, std::int64_t parent, int source);
  /// SymbolDB.setSource: a label can't be DEFAULT, nor a symbol change to or from it.
  [[nodiscard]] Result<void> set_symbol_source(std::int64_t id, int source);
  /// Symbol.setName.
  [[nodiscard]] Result<void> rename_symbol(std::int64_t id, std::string_view name, int source);
  /// Symbol.setNamespace.
  [[nodiscard]] Result<void> move_symbol(std::int64_t id, std::int64_t parent);
  /// Both at once, as one change (Symbol.setNameAndNamespace).
  [[nodiscard]] Result<void> rename_and_move_symbol(std::int64_t id, std::string_view name, std::int64_t parent, int source);
  /// SymbolTable.removeSymbolSpecial: on a function, the next label takes over, else it goes back
  /// to its default name. False if there's nothing to remove.
  [[nodiscard]] Result<bool> remove_symbol(std::int64_t id);
  /// Symbol.setPrimary. False if it already is, or a function holds the address.
  [[nodiscard]] Result<bool> set_primary(std::int64_t id);
  /// SetLabelPrimaryCmd: as set_primary, but where a function holds the address the function
  /// takes the label's name, and the label the function's.
  [[nodiscard]] Result<void> set_label_primary(std::int64_t id);
  /// Symbol.setPinned: anchored to its address when the image base or its block moves.
  [[nodiscard]] Result<void> set_pinned(std::int64_t id, bool pinned);
  /// SymbolTable.createNameSpace.
  [[nodiscard]] Result<std::int64_t> create_namespace(std::int64_t parent, std::string_view name, int source);
  /// SymbolTable.createClass.
  [[nodiscard]] Result<std::int64_t> create_class(std::int64_t parent, std::string_view name, int source);
  /// Whether a namespace's symbol is a class's (SymbolType.CLASS).
  [[nodiscard]] Result<bool> is_class(std::int64_t id);
  /// SymbolManager.convertNamespaceToClass: a new symbol takes over its children and its name.
  [[nodiscard]] Result<std::int64_t> convert_to_class(std::int64_t id);
  /// The names of the labels (SymbolType.LABEL) at an address, as this step has them: the
  /// listing model shows them only once the step is done.
  [[nodiscard]] Result<std::vector<std::string>> label_names_at(program::Address address);
  /// The stored symbol called `name` at an address, or none.
  [[nodiscard]] Result<std::optional<std::int64_t>> find_symbol(program::Address address, std::string_view name,
                                                               std::optional<std::int64_t> parent = std::nullopt);
  /// The namespace called `name` in `parent`, or none.
  [[nodiscard]] Result<std::optional<std::int64_t>> find_namespace(std::int64_t parent, std::string_view name, bool functions = true);
  /// NamespaceUtils.getNamespace: a function of that name whose body holds `address`, else a
  /// namespace of that name that isn't a function.
  [[nodiscard]] Result<std::optional<std::int64_t>> find_namespace_at(std::int64_t parent, std::string_view name, std::optional<program::Address> address);
  /// SourceType's priority: DEFAULT 1, ANALYSIS (and AI) 2, IMPORTED 3, USER_DEFINED 4.
  [[nodiscard]] int source_priority(int source) const;

  // References. `type` is a RefType's value (ref_type()), `op` an operand or -1 for the mnemonic.
  [[nodiscard]] int ref_type(std::string_view name) const;
  /// RefTypeFactory.getDefaultMemoryRefType: what a new reference to `to` from an operand is.
  [[nodiscard]] Result<int> default_memory_ref_type(program::Address from, int op, program::Address to, listing::ListingModel& model);
  /// RefTypeFactory.getDefaultStackRefType.
  [[nodiscard]] Result<int> default_stack_ref_type(program::Address from, int op, listing::ListingModel& model);
  /// ReferenceManager.addMemoryReference: replaces any stack or register reference on the operand.
  [[nodiscard]] Result<void> add_memory_reference(program::Address from, program::Address to, int type, int source, int op);
  [[nodiscard]] Result<void> add_stack_reference(program::Address from, int op, int offset, int type, int source);
  [[nodiscard]] Result<void> add_register_reference(program::Address from, int op, program::Address reg, int type, int source);
  [[nodiscard]] Result<void> add_offset_reference(program::Address from, program::Address to, bool to_is_base, std::int64_t offset, int type, int source, int op);
  [[nodiscard]] Result<void> add_shifted_reference(program::Address from, program::Address to, int shift, int type, int source, int op);
  [[nodiscard]] Result<void> remove_reference(program::Address from, program::Address to, int op);
  [[nodiscard]] Result<void> remove_references_from(program::Address from);
  [[nodiscard]] Result<void> remove_references_to(program::Address to);
  /// ReferenceManager.addReference: a reference put back as it was read: an external one onto
  /// its location (the operand's others gone), a stack, register, offset, shifted or memory one,
  /// then its primary flag (its symbol association isn't kept).
  [[nodiscard]] Result<void> restore_reference(const program::Reference& ref);
  [[nodiscard]] Result<void> set_reference_primary(program::Address from, program::Address to, int op, bool primary);
  /// Ties a reference to a symbol, or with -1 lets it go (setAssociation, removeAssociation).
  [[nodiscard]] Result<void> set_reference_association(program::Address from, program::Address to, int op, std::int64_t symbol);
  /// Set Operand Label: the reference shows the label `name` (in namespace `parent`, 0 the global
  /// one) at its target (ReferenceManager.setAssociation), or its primary again with none.
  [[nodiscard]] Result<void> set_operand_label(program::Address from, program::Address to, int op, const std::optional<std::string>& name, std::int64_t parent);
  [[nodiscard]] Result<void> set_reference_type(program::Address from, program::Address to, int op, int type);
  [[nodiscard]] Result<void> add_entry_point(program::Address to);
  [[nodiscard]] Result<void> remove_entry_point(program::Address to);

  // Data types.
  /// DataTypeParser: a type's name, in the program or built in, then `*`, `*32` and `[n]`.
  [[nodiscard]] Result<TypeSpec> parse_type(std::string_view text);
  /// Where parse_type looks for a named type it doesn't have, before the built-ins: the id it's
  /// given (a type editor's copy brings it in from its original's manager); none goes on.
  void set_type_fallback(std::function<Result<std::optional<std::int64_t>>(std::string_view)> fallback) { type_fallback_ = std::move(fallback); }
  /// The built-in type called `name`, whatever else in the program has that name: what
  /// `new StringDataType()` and its like are to analyzers.
  [[nodiscard]] Result<TypeSpec> builtin_type(std::string_view name);
  /// DataTypeManager.resolve: the type's id, adding what the program doesn't have yet.
  [[nodiscard]] Result<std::int64_t> resolve_type(const TypeSpec& type);
  /// DataTypeManager.addDataType(dt, handler): as resolve_type, a type of its name where it goes
  /// settled by the handler.
  [[nodiscard]] Result<std::int64_t> resolve_type(const TypeSpec& type, ConflictHandler handler);
  /// The same of a new type given this manager's own archive as its source
  /// (setSourceArchive(getLocalSourceArchive())) and an identity of its own: one of its name there
  /// makes it a .conflict, whatever the handler, as resolve does a type of a source.
  [[nodiscard]] Result<std::int64_t> resolve_local_type(const TypeSpec& type, ConflictHandler handler);
  /// Structure.replaceAtOffset where the component there is as long as `type` (StructureDB's quick
  /// update): the component's record takes the type, name and comment, and the parent links move.
  /// The structure is the type of the data holding `at`, the offset `at`'s within it.
  [[nodiscard]] Result<void> replace_component(program::Address at, const TypeSpec& type, std::optional<std::string> name, std::optional<std::string> comment);
  [[nodiscard]] int type_length(const TypeSpec& type);
  /// DataTypeManager.resolve of a whole definition: an equivalent type at its path or one of its
  /// .conflict names, or else the type made, under a .conflict name if its own is taken. Its id.
  [[nodiscard]] Result<std::int64_t> define_type(const TypeDefinition& definition);
  /// DataTypeManager.getUniqueName: `base`, else base_1, base_2 … (a base ending in _<digits>
  /// counting on from them), the first not taken in `category` ("/" the root).
  [[nodiscard]] std::string unique_type_name(const std::string& category, std::string base);
  /// DataType.replaceWith of a stored type with a definition of its own kind, as define_type would
  /// build it: its name and category stay, the rest is the definition's (a typedef's settings
  /// copied, as copyTypeDefSettings does). The editors' Apply.
  [[nodiscard]] Result<void> replace_definition(std::int64_t id, const TypeDefinition& definition);
  /// DataType.replaceWith of a stored type with another manager's type of its kind (the type
  /// editors' Apply): its name and category stay, the rest is `type`'s, what it holds resolved here.
  [[nodiscard]] Result<void> replace_type_with(std::int64_t id, const DataTypePtr& type);
  /// A stored type's members changed as its DB type changes them: StructureDB.replaceAtOffset on a
  /// structure that isn't packed, Structure.add and Union.add, FunctionDefinition.setReturnType and
  /// replaceArgument. What they throw is the error, in Java's words.
  [[nodiscard]] Result<void> replace_struct_component(std::int64_t id, int offset, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                                      const std::optional<std::string>& comment);
  [[nodiscard]] Result<void> add_composite_component(std::int64_t id, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                                     const std::optional<std::string>& comment);
  /// Composite.insert at an ordinal; delete(Set<Integer>); Structure.clearComponent;
  /// insertBitField (at an ordinal), insertBitFieldAt (at an offset) or addBitField (neither);
  /// the packing (none, 0 the default, or explicit) and minimum alignment (-1 the machine's, 0
  /// the default, or explicit); Structure.setLength.
  [[nodiscard]] Result<void> insert_composite_component(std::int64_t id, int ordinal, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                                        const std::optional<std::string>& comment);
  [[nodiscard]] Result<void> delete_composite_components(std::int64_t id, const std::vector<int>& ordinals);
  /// A stored composite edited as its DB object edits itself, by `edit` on a copy with TypeMaker's
  /// operations (Composite.add, addBitField and the rest, of types from outside it), then stored,
  /// what holds it told of a new size (a union's only if it changed).
  [[nodiscard]] Result<void> edit_stored_composite(std::int64_t id, const std::function<Result<void>(TypeMaker&, DataType&)>& edit);
  [[nodiscard]] Result<void> clear_struct_component(std::int64_t id, int ordinal);
  struct BitFieldPlace {
    std::optional<int> ordinal, offset;
    int byte_width = 0, bit_offset = 0;
  };
  [[nodiscard]] Result<void> insert_composite_bitfield(std::int64_t id, const BitFieldPlace& at, const TypeSpec& base, int bits, const std::optional<std::string>& name,
                                                       const std::optional<std::string>& comment);
  [[nodiscard]] Result<void> set_composite_packing(std::int64_t id, std::optional<int> packing);
  [[nodiscard]] Result<void> set_composite_alignment(std::int64_t id, int alignment);
  [[nodiscard]] Result<void> set_struct_length(std::int64_t id, int length);
  /// Structure.replace of the member of an ordinal (an undefined byte's taking the undefined bytes
  /// after it, a bit-field's every bit-field over its bytes) and Structure.insertAtOffset, as
  /// StructureDB does them.
  [[nodiscard]] Result<void> replace_composite_component(std::int64_t id, int ordinal, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                                         const std::optional<std::string>& comment);
  [[nodiscard]] Result<void> insert_struct_component_at(std::int64_t id, int offset, const TypeSpec& type, int length, const std::optional<std::string>& name,
                                                        const std::optional<std::string>& comment);
  /// DataTypeComponent.setFieldName and setComment of the member of an ordinal: an outer none
  /// leaves it, an inner none (or blank) clears it. An undefined byte's are left as they are.
  [[nodiscard]] Result<void> set_component_text(std::int64_t id, int ordinal, const std::optional<std::optional<std::string>>& name,
                                                const std::optional<std::optional<std::string>>& comment);
  /// StructureDB.dataTypeSizeChanged(member) of the composite alone: its members of that type
  /// take the undefined bytes after them that their type needs (the editors' consumeByComponent).
  [[nodiscard]] Result<void> fit_components(std::int64_t id, std::int64_t member);
  /// EnumDB.add (a name it hasn't, a value in its range) and remove (the first value of the name,
  /// if any).
  [[nodiscard]] Result<void> add_enum_value(std::int64_t id, const std::string& name, std::int64_t value, const std::optional<std::string>& comment);
  [[nodiscard]] Result<void> remove_enum_value(std::int64_t id, const std::string& name);
  /// A type's default setting set (a number or a string) or cleared (none), or a member's: as
  /// DataTypeSettingsDB and ComponentDBSettings take it. Outside a program only a typedef's
  /// typedef settings can change, and the rest are ignored as Java ignores them. In a program a
  /// typedef, enum or pointer takes any key, a built-in only those of its own settings that aren't
  /// TypeDef ones, an array its element's, a defined member whose type offers a setting any, and a
  /// composite or function definition none.
  [[nodiscard]] Result<void> set_default_setting(std::int64_t id, std::optional<int> ordinal, const std::string& name,
                                                 const std::optional<std::variant<std::int64_t, std::string>>& value);
  /// A setting's stored value: a long or a string.
  using SettingValue = std::variant<std::int64_t, std::string>;
  /// Each defined member's default settings (ComponentDBSettings.getNames and getValue), in
  /// ordinal order: none outside a program.
  [[nodiscard]] Result<std::vector<std::map<std::string, SettingValue>>> member_settings(std::int64_t composite);
  /// cloneAllComponentSettings (`only_changed` false) or updateOriginalComponentSettings: each
  /// defined member's settings made those given, by its place among them (clearAllSettings,
  /// then setValue each).
  [[nodiscard]] Result<void> set_member_settings(std::int64_t composite, const std::vector<std::map<std::string, SettingValue>>& settings, bool only_changed);
  /// Whether default settings of built-ins and members are kept here: a program's manager, or an
  /// editor's copy of one of its types (allowsDefaultComponentSettings).
  [[nodiscard]] bool keeps_member_settings() const { return manager_kind() == ArchiveKind::Program; }
  [[nodiscard]] Result<void> set_definition_return(std::int64_t id, const TypeSpec& type);
  /// FunctionDefinitionDB.setNoReturn and setCallingConvention (restrictive: a name neither the
  /// compiler spec nor the generic ones have is Java's InvalidInputException, InvalidArgument).
  [[nodiscard]] Result<void> set_definition_noreturn(std::int64_t id, bool noreturn);
  [[nodiscard]] Result<void> set_definition_convention(std::int64_t id, std::string_view convention);
  [[nodiscard]] Result<void> replace_definition_argument(std::int64_t id, int ordinal, const std::optional<std::string>& name, const TypeSpec& type,
                                                         const std::optional<std::string>& comment);
  /// A function definition's argument as ParameterDefinitionImpl holds it: its name is "" for none
  /// (getName), and so it's stored.
  struct DefinitionArgument {
    TypeSpec type;
    std::string name;
    std::optional<std::string> comment;
  };
  /// FunctionDefinitionDB.setArguments: every argument replaced, each checked as
  /// VariableUtilities.checkDataType checks it (a function definition or an array of none taken as
  /// a pointer) and resolved.
  [[nodiscard]] Result<void> set_definition_arguments(std::int64_t id, const std::vector<DefinitionArgument>& args);
  [[nodiscard]] Result<void> set_definition_varargs(std::int64_t id, bool varargs);
  /// VariableUtilities.checkDataType of a type as written, for a return (`void_ok`) or an argument:
  /// the type to resolve, or Java's message.
  [[nodiscard]] Result<TypeSpec> checked_variable_type(const TypeSpec& type, bool void_ok);
  /// The path of the type with this id (DataType.getPathName).
  [[nodiscard]] std::string type_path(std::int64_t id);

  // Functions. `id` is a function's symbol id. As in Ghidra, an edit of a thunk changes what it
  // thunks.
  using Ranges = std::vector<std::pair<program::Address, program::Address>>;
  [[nodiscard]] Result<std::optional<std::int64_t>> function_at(program::Address entry);
  /// SymbolTable.getSymbolIterator(from, true)'s first, as this step has it, for
  /// FollowFlow.getNextSymbolAddress: the first stored symbol's address at or after `from` in its
  /// space, when memory holds it; nothing otherwise (NO_ADDRESS).
  [[nodiscard]] Result<std::optional<program::Address>> next_symbol_address(program::Address from);
  /// A function's parameter or local by name.
  [[nodiscard]] Result<std::optional<std::int64_t>> find_variable(std::int64_t function, std::string_view name);
  /// A function's variables as they are now (Function.getAllVariables): the parameters with their
  /// storage, the convention's auto-parameters among them, then the locals.
  struct VariableView {
    std::string name;
    program::VariableStorage storage;
    int first_use = 0;
    bool local = false;
    bool undefined_type = false;  ///< Undefined.isUndefined of its type
  };
  [[nodiscard]] Result<std::vector<VariableView>> function_variables(std::int64_t id);
  /// The names of the function's own symbols that aren't parameters (its locals among them).
  [[nodiscard]] Result<std::vector<std::string>> function_child_names(std::int64_t id);
  /// Function.getName.
  [[nodiscard]] Result<std::string> function_name(std::int64_t id);
  /// getSignature(true).getPrototypeString(includeCallingConvention): the formal signature.
  [[nodiscard]] Result<std::string> prototype_text(std::int64_t id, bool include_convention);
  /// A stored type's isEquivalent(other).
  [[nodiscard]] Result<bool> equivalent(std::int64_t stored, const DataTypePtr& other);
  /// DataTypeManager.getKnownCallingConventionNames contains it: the compiler spec's (a program's;
  /// an archive's are the generic ones, not among these) and those its definitions have stored.
  [[nodiscard]] Result<bool> knows_calling_convention(std::string_view name);
  /// GenericCallingConvention.getGenericCallingConvention found one: __stdcall, __cdecl,
  /// __fastcall, __thiscall or __vectorcall, with or without the underscores, in any case.
  [[nodiscard]] static bool generic_calling_convention(std::string_view name);
  /// isEquivalent(other) of a type outside the program that its own manager holds (an archive's
  /// DataTypeDB, as archive_type gives it).
  [[nodiscard]] Result<bool> equivalent(const DataTypePtr& existing, const DataTypePtr& other);
  /// FunctionManager.createFunction, or createThunkFunction with `thunked`.
  [[nodiscard]] Result<std::int64_t> create_function(program::Address entry, const Ranges& body, std::string_view name, std::int64_t parent, int source,
                                                     std::optional<std::int64_t> thunked = std::nullopt);
  /// CreateFunctionCmd, short of finding thunks: a function at `entry`, of the code that flows from
  /// it and that no other function holds, named by the label there. `model` says what's there.
  [[nodiscard]] Result<std::int64_t> create_function_at(program::Address entry, listing::ListingModel& model);
  /// `referring` is the thunks on the way here, which it mustn't take in.
  [[nodiscard]] Result<std::int64_t> create_function_at(program::Address entry, listing::ListingModel& model, std::vector<program::Address>& referring);
  /// CreateFunctionCmd(null, entry, body, …) with the body given: a thunk where what's at `entry`
  /// only goes on elsewhere. None where a function of more than one address is there already (the
  /// command's success with no function of its own).
  [[nodiscard]] Result<std::optional<std::int64_t>> create_function_with_body(program::Address entry, const program::AddressSet& body, listing::ListingModel& model);
  /// CreateFunctionCmd.resolveThunk: `entry`, made a thunk or found to be one, with `body` or what
  /// the instruction there covers. False if it isn't one.
  [[nodiscard]] Result<bool> make_thunk(program::Address entry, const program::AddressSet* body, listing::ListingModel& model, bool side_effects_matter = true);
  /// CreateThunkFunctionCmd.isThunk: whether what starts at `entry` only goes on elsewhere.
  [[nodiscard]] bool is_thunk(program::Address entry, listing::ListingModel& model) { return thunked_address(entry, model).has_value(); }
  /// CreateThunkFunctionCmd.getThunkedAddr: where what starts at `entry` only goes on to. An address
  /// that isn't valid is a computed flow nothing refers to yet. Where side effects don't matter
  /// (checkForSideEffects), a function that does more on the way still counts.
  [[nodiscard]] std::optional<program::Address> thunked_address(program::Address entry, listing::ListingModel& model, bool side_effects_matter = true);
  /// The compiler spec's p-code injections, compiled the first time they're asked for.
  [[nodiscard]] const decomp::InjectLibrary* injects(listing::ListingModel& model);
  /// Where `entry` thunks to, for when only what's computing it knows: for the next that's made.
  void hint_thunk(program::Address entry, program::Address target) { thunk_hint_ = std::pair(entry, target); }
  /// subtractBodyFromExisting: what `body` leaves for a function at `entry`, others giving up to it
  /// what lies between.
  [[nodiscard]] Result<program::AddressSet> subtract_body(program::Address entry, program::AddressSet body, listing::ListingModel& model);
  /// ExternalLocation.createFunction: the external label `id` becomes a function. Gives its new id.
  [[nodiscard]] Result<std::int64_t> create_external_function(std::int64_t id);
  /// ExternalManager.addExtFunction(library, label, null, source): a function location of that
  /// label in the library, reusing one with no address. Gives its EXTERNAL address.
  [[nodiscard]] Result<program::Address> add_library_function(std::string_view library, std::string_view label, int source);
  /// ExternalManager.addExtFunction(Library.UNKNOWN, name, null, source): where it is, in EXTERNAL.
  [[nodiscard]] Result<std::optional<program::Address>> add_external_function_named(std::string_view name, int source) {
    return add_external_function(name, source);
  }
  /// ExternalLocation.setDataType.
  [[nodiscard]] Result<void> set_external_data_type(std::int64_t id, const TypeSpec& type);
  /// ReferenceManager.addExternalReference(from, library, label, address, ...): the library and a
  /// location in it, found or made, and a reference to it from the operand, which loses any other.
  /// Gives the location's EXTERNAL address.
  [[nodiscard]] Result<program::Address> add_external_reference(program::Address from, std::string_view library, std::string_view label,
                                                               std::optional<program::Address> location, int source, int op, int type);
  /// ExternalManager.addExtLocation(library name, label, address, source): the library, and the
  /// location in it with that label (at that address, else one with none), found or made. Gives
  /// its EXTERNAL address and symbol id.
  [[nodiscard]] Result<std::pair<program::Address, std::int64_t>> add_external_location(std::string_view library, std::string_view label,
                                                                                      std::optional<program::Address> location, int source);
  /// ExternalLocation.createFunction for the location at an EXTERNAL address. Gives its id.
  [[nodiscard]] Result<std::int64_t> external_location_function(program::Address at);
  /// Edit External Location (EditExternalLocationPanel.updateExternalLocation): the location at an
  /// EXTERNAL address moved into `library` (made if there's none, its program set to `path` where
  /// given), then ExternalLocation.setLocation(label, location, USER_DEFINED): no label is its
  /// original name back (else its default one); a label's namespaces (`label_namespaces`, for one
  /// written a::b::name) are found or made under the library. `source` is Java's USER_DEFINED.
  [[nodiscard]] Result<void> edit_external_location(program::Address at, std::string_view library, const std::optional<std::string>& path,
                                                    std::optional<std::string> label, const std::optional<std::vector<std::string>>& label_namespaces,
                                                    std::optional<program::Address> location, int source);
  /// getFunctionsOverlapping, by what `model` says.
  [[nodiscard]] static std::vector<const program::Function*> functions_overlapping(const program::AddressSet& set, const listing::ListingModel& model);
  /// FunctionManager.removeFunction. A named function leaves a label behind. False if there's none.
  [[nodiscard]] Result<bool> remove_function(program::Address entry);
  [[nodiscard]] Result<void> set_function_body(std::int64_t id, const Ranges& body);
  [[nodiscard]] Result<void> set_thunked(std::int64_t id, std::optional<std::int64_t> target);
  [[nodiscard]] Result<void> set_varargs(std::int64_t id, bool on);
  [[nodiscard]] Result<void> set_inline(std::int64_t id, bool on);
  [[nodiscard]] Result<void> set_noreturn(std::int64_t id, bool on);
  [[nodiscard]] Result<void> set_custom_storage(std::int64_t id, bool on);
  [[nodiscard]] Result<void> set_stack_purge(std::int64_t id, int purge);
  [[nodiscard]] Result<void> set_local_size(std::int64_t id, int size);
  [[nodiscard]] Result<void> set_return_offset(std::int64_t id, int offset);
  [[nodiscard]] Result<void> set_signature_source(std::int64_t id, int source);
  [[nodiscard]] Result<void> set_calling_convention(std::int64_t id, std::string_view name);
  /// DataTypeManagerDB.getCallingConventionID(name, false): the name kept in the program's calling
  /// conventions whether the compiler spec has it or not (as a demangled function's, or DWARF's
  /// Rust fixup's), so that set_calling_convention takes it.
  [[nodiscard]] Result<void> add_calling_convention_name(std::string_view name);
  [[nodiscard]] Result<void> set_call_fixup(std::int64_t id, std::optional<std::string> name);
  [[nodiscard]] Result<std::optional<std::string>> call_fixup(std::int64_t id);
  [[nodiscard]] Result<void> set_return(std::int64_t id, const std::optional<TypeSpec>& type, program::VariableStorage storage, int source);
  [[nodiscard]] Result<void> set_return_type(std::int64_t id, const TypeSpec& type, int source);
  /// Function.updateFunction: the convention, return and parameters at once, as a dialog applies.
  [[nodiscard]] Result<void> update_function(std::int64_t id, std::optional<std::string> convention, const std::optional<NewVariable>& result,
                                             std::vector<NewVariable> params, FunctionUpdate update, bool force, int source);
  /// What applying a C prototype came to (FunctionsXmlMgr.tryToParseTypeInfoComment).
  struct PrototypeOutcome {
    enum class Kind : std::uint8_t { Applied, Unparsed, Failed } kind = Kind::Applied;
    bool unsupported = false;  ///< Unparsed: outside CParser's prototype subset, so Ghidra may take it
    std::string message;
  };
  /// CParserUtils.parseSignature, then ApplyFunctionSignatureCmd as FunctionsXmlMgr runs it (no
  /// convention preserved, a default name renamed, empty composites kept). A failed apply keeps
  /// what it did, as Java's does: only a database error is an error.
  [[nodiscard]] Result<PrototypeOutcome> apply_prototype(std::int64_t id, std::string_view text, int source);
  /// ApplyFunctionSignatureCmd(entry, definition, source): as apply_prototype applies a parsed
  /// one. A type the program doesn't have (another manager's typedef, composite …, or a pointer or
  /// array of one) is resolved as updateFunction resolves it, the return first. Inside step().
  [[nodiscard]] Result<PrototypeOutcome> apply_signature(std::int64_t id, const DataType& definition, int source, SignatureOptions options = {});

  // Function Comparison's applies: what another function has, of this program or
  // another, read as `model` has it. They run inside step().
  struct ApplySource {
    const listing::ListingModel& model;
    const program::Function& function;
  };
  /// FunctionUtility.applyNameAndNamespace: the other function's name, with its source, in the
  /// namespace of the same path here, which getOrCreateTargetNamespace makes where there's none
  /// (a class as a class, with the other program's sources).
  [[nodiscard]] Result<void> apply_function_name(std::int64_t id, const ApplySource& from);
  /// FunctionUtility.applySignature(this one, from, empty_composites, null): the other's calling
  /// convention (between programs of the same language and compiler spec, one this program knows),
  /// its return and parameters, their names made unique here, their types resolved as
  /// updateFunction resolves them (with `empty_composites`, through a Cleaner), its custom storage
  /// between programs of the same language, inline, no-return and varargs, its call fixup between
  /// the same languages, and then its name.
  [[nodiscard]] Result<void> apply_function_signature(std::int64_t id, const ApplySource& from, bool empty_composites);

  /// DataTypeCleaner(this manager, true): another manager's types as its scratch manager holds
  /// them over a run of clean() calls, each composite this program has no equivalent of (by its
  /// base name in its category) made empty, as new StructureDataType(path, name, 0) or
  /// UnionDataType replaces it, its description kept: the skeleton types of Function Comparison.
  class Cleaner {
   public:
    explicit Cleaner(Editor& editor) : editor_(editor) {}
    Cleaner(const Cleaner&) = delete;
    Cleaner& operator=(const Cleaner&) = delete;
    ~Cleaner();
    /// The type as the scratch manager has it, what's been cleaned before still cleaned.
    [[nodiscard]] Result<DataTypePtr> clean(const DataTypePtr& type);

   private:
    DataTypePtr copy(const DataTypePtr& type);
    Result<bool> retained(const DataTypePtr& composite);
    Editor& editor_;
    std::map<const DataType*, DataTypePtr> copies_;
    /// What's been copied, kept so that no type made later (a parameter's fresh pointer) takes the
    /// address of one gone and with it that one's copy.
    std::vector<DataTypePtr> originals_;
    std::vector<DataTypePtr> composites_;  ///< in the order the scratch manager made them
  };
  /// A function as the editor shows it, its thunk target's signature with its own name. Needs no step.
  [[nodiscard]] Result<FunctionEdit> function_edit(std::int64_t id);
  /// FunctionSignatureParser and FunctionEditorModel.setFunctionData: `text` in `edit`'s place, as
  /// `int foo (char *s, ...)`. `edit` is left as it was on an error. For a function definition
  /// (`definition`), a parameter named param_N keeps that name, as the parser gives it.
  [[nodiscard]] Result<void> parse_signature(FunctionEdit& edit, std::string_view text, bool definition = false);
  /// A function definition as Edit Function Signature parses against it (the parser's original
  /// signature): its name, return and arguments; none is FunctionDefinitionDataType("newFunction").
  [[nodiscard]] Result<FunctionEdit> definition_edit(std::optional<std::int64_t> id);
  /// FunctionDefinition.getPrototypeString(false) ("undefined newFunction(void)" for none).
  [[nodiscard]] std::string definition_prototype(std::optional<std::int64_t> id);
  /// getDefinedCallingConventionNames: the compiler spec's, or with none the generic ones, sorted.
  [[nodiscard]] std::vector<std::string> defined_calling_convention_names();
  /// Function.setThunkedFunction: `id` goes on to `target`, or with none, is a function again.
  [[nodiscard]] Result<void> set_thunked_function(std::int64_t id, std::optional<std::int64_t> target);
  /// HighFunctionDBUtil.writeOverride: the call at `callsite`, in `function`, as if to `signature`.
  [[nodiscard]] Result<void> write_call_override(std::int64_t function, program::Address callsite, const FunctionEdit& signature);
  [[nodiscard]] Result<bool> remove_call_override(std::int64_t function, program::Address callsite);
  /// FunctionDataView.getFunctionSignatureText.
  [[nodiscard]] std::string signature_text(const FunctionEdit& edit);
  /// FunctionEditorModel.apply.
  [[nodiscard]] Result<void> apply_function_edit(std::int64_t id, const FunctionEdit& edit);
  /// DataType.getName.
  [[nodiscard]] std::string type_text(const TypeSpec& type);
  /// The same of a type the decompiler gave.
  [[nodiscard]] std::string high_type_text(const decomp::HighSymbol& symbol) { return type_text(type_of_high(symbol.type)); }
  // What the decompiler says of a function, written to the program (HighFunctionDBUtil). They run
  // inside step().
  /// RenameVariableTask: `symbol` is what the cursor is on and `varnode` the use it's at, or -1.
  [[nodiscard]] Result<void> rename_high_variable(std::int64_t id, const decomp::DecodedFunction& high, const decomp::HighSymbol& symbol, int varnode,
                                                  std::string_view name, int source);
  /// RetypeLocalAction.retypeSymbol.
  [[nodiscard]] Result<void> retype_high_variable(std::int64_t id, const decomp::DecodedFunction& high, const decomp::HighSymbol& symbol, int varnode,
                                                  const TypeSpec& type);
  /// RetypeReturnAction: the parameters committed first where the decompile's differ from
  /// the database's (commitParamsToDatabase, NO_COMMIT, USER_DEFINED), then Function.setReturnType,
  /// USER_DEFINED.
  [[nodiscard]] Result<void> retype_high_return(std::int64_t id, const decomp::DecodedFunction& high, const TypeSpec& type);
  /// Whether retype_high_return commits the parameters too: what Ghidra asks about first
  /// (checkFullCommit).
  [[nodiscard]] bool high_return_needs_commit(std::int64_t id, const decomp::DecodedFunction& high);
  /// FillOutStructureCmd.commitVariable: updateDBVariable(var.getSymbol(), null, `type`,
  /// USER_DEFINED) of the variable at `varnode` as splitOutMergeGroup isolates it (-1: the whole).
  [[nodiscard]] Result<void> commit_high_variable_type(std::int64_t id, const decomp::DecodedFunction& high, const decomp::HighSymbol& symbol, int varnode,
                                                       const TypeSpec& type);
  /// The program's type for one the decompiler gives (PcodeDataTypeManager.decodeDataType).
  [[nodiscard]] TypeSpec type_from_high(const decomp::HighType& type) { return type_of_high(type); }
  /// HighFunctionDBUtil.updateDBVariable as Function Comparison's variable applies call it: the
  /// symbol as the decompile has it (no split, and no commit but getDatabaseParameter's), its
  /// name and type each left as they are where none is given.
  [[nodiscard]] Result<void> update_db_variable(std::int64_t id, const decomp::DecodedFunction& high, const decomp::HighSymbol& symbol, std::optional<std::string> name,
                                                std::optional<TypeSpec> type, int source);
  /// VariableUtilities.findOrCreateClassStruct as the function and the types are now.
  [[nodiscard]] Result<std::optional<program::VarType>> class_structure(std::int64_t function) { return class_struct_now(function); }
  /// IsolateVariableTask: the use at `varnode` becomes a variable of its own, called `name`.
  [[nodiscard]] Result<void> isolate_high_variable(std::int64_t id, const decomp::DecodedFunction& high, const decomp::HighSymbol& symbol, int varnode,
                                                   std::string_view name, int source);
  /// CommitParamsAction and CommitLocalsAction.
  [[nodiscard]] Result<void> commit_high_parameters(std::int64_t id, const decomp::DecodedFunction& high);
  /// HighFunctionDBUtil.commitParamsToDatabase as analysis does it, types and all.
  [[nodiscard]] Result<void> commit_analyzed_parameters(std::int64_t id, const decomp::DecodedFunction& high, bool commit_void);
  [[nodiscard]] Result<void> commit_high_locals(std::int64_t id, const decomp::DecodedFunction& high, int source);
  [[nodiscard]] Result<std::int64_t> add_parameter(std::int64_t id, const NewVariable& variable, int source);
  [[nodiscard]] Result<std::int64_t> insert_parameter(std::int64_t id, int ordinal, const NewVariable& variable, int source);
  [[nodiscard]] Result<void> remove_parameter(std::int64_t id, int ordinal);
  [[nodiscard]] Result<void> move_parameter(std::int64_t id, int from, int to);
  [[nodiscard]] Result<std::int64_t> add_local(std::int64_t id, const NewVariable& variable, int source);
  /// HighFunctionDBUtil.writeUnionFacet (Force Union Field): the union field `field` (-1 for none)
  /// forced on what the hash finds at `at`, or on everything there where `address_based`, as a
  /// local of `type` in the hash's storage named for the field and address. Facets of types no
  /// longer unions go first; one already there for it is renamed and retyped.
  [[nodiscard]] Result<void> write_union_facet(std::int64_t id, const TypeSpec& type, int field, program::Address at, std::uint64_t hash, bool address_based,
                                               int source);
  /// Takes a parameter or local away, by its symbol.
  [[nodiscard]] Result<void> remove_variable(std::int64_t symbol_id);
  [[nodiscard]] Result<void> retype_variable(std::int64_t symbol_id, const TypeSpec& type, bool force, int source);
  /// Variable.setDataType with storage.
  [[nodiscard]] Result<void> retype_variable(std::int64_t symbol_id, const TypeSpec& type, program::VariableStorage storage, bool force, int source);
  [[nodiscard]] Result<void> set_variable_comment(std::int64_t symbol_id, std::optional<std::string> comment);
  [[nodiscard]] Result<std::optional<std::string>> variable_comment(std::int64_t symbol_id);
  /// StackFrame.createVariable and clearVariable.
  [[nodiscard]] Result<std::int64_t> create_stack_variable(std::int64_t id, std::string_view name, int offset, const std::optional<TypeSpec>& type, int source);
  [[nodiscard]] Result<void> clear_stack_variable(std::int64_t id, int offset);
  [[nodiscard]] Result<void> add_function_tag(std::int64_t id, std::string_view name);
  /// The tag manager's own: createFunctionTag (one of that name stays as it is),
  /// setComment, setName (onto a name another tag has: refused, or merged into it with `merge`),
  /// and deleting a tag with its mappings (false where there's none).
  [[nodiscard]] Result<void> create_function_tag(std::string_view name, std::string_view comment);
  [[nodiscard]] Result<void> set_function_tag_comment(std::string_view name, std::string_view comment);
  [[nodiscard]] Result<void> rename_function_tag(std::string_view name, std::string_view new_name, bool merge);
  [[nodiscard]] Result<bool> delete_function_tag(std::string_view name);
  [[nodiscard]] Result<void> remove_function_tag(std::int64_t id, std::string_view name);

  // Equates. `hash` is DynamicHash.calcConstantHash's for the instruction, or 0.
  [[nodiscard]] Result<std::optional<std::int64_t>> find_equate(std::string_view name);
  /// Equate.getValue of the equate with that key; none where there is no such equate.
  [[nodiscard]] Result<std::optional<std::int64_t>> equate_value(std::int64_t equate);
  [[nodiscard]] Result<std::int64_t> create_equate(std::string_view name, std::int64_t value);
  [[nodiscard]] Result<void> add_equate_reference(std::int64_t equate, program::Address at, int op, std::uint64_t hash);
  [[nodiscard]] Result<void> set_equate(program::Address at, int op, std::int64_t value, std::string_view name, std::uint64_t hash);
  /// Takes the equate at an address and operand, or with a hash; an equate goes with its last use.
  [[nodiscard]] Result<bool> remove_equate_reference(program::Address at, int op, std::optional<std::uint64_t> hash = std::nullopt);
  [[nodiscard]] Result<bool> remove_equate(std::string_view name);
  [[nodiscard]] Result<void> rename_equate(std::string_view from, std::string_view to);
  /// Apply Enum (CreateEnumEquateCommand): the enum's equates on the matching operand scalars of
  /// the instructions in `ranges`. How many it set.
  [[nodiscard]] Result<int> apply_enum(std::int64_t enum_id, const std::vector<std::pair<program::Address, program::Address>>& ranges, bool sub_operands,
                                       listing::ListingModel& model);

  // Code units. `model` says what's defined now: within one step it doesn't see what the step did.
  /// Disassembler.disassemble: what flows from `start`, and what it made. What's in the way is
  /// marked with Error bookmarks, as Ghidra marks it.
  [[nodiscard]] Result<program::AddressSet> disassemble(program::Address start, listing::ListingModel& model, const DisassembleOptions& options);
  [[nodiscard]] Result<program::AddressSet> disassemble(program::Address start, listing::ListingModel& model, const program::AddressSet* restricted = nullptr,
                                                        bool follow = true);
  [[nodiscard]] Result<void> clear_code_units(program::Address start, program::Address end, bool clear_context, listing::ListingModel& model);
  /// `replace` takes the place of the data starting at `at`, as a change of type does. `length` is
  /// a string's, where the caller knows it.
  [[nodiscard]] Result<void> create_data(program::Address at, const TypeSpec& type, listing::ListingModel& model, bool replace = false, std::optional<int> length = std::nullopt);
  /// DataUtilities.reconcileAppliedDataType: with `stack_pointers`, a default pointer applied to a
  /// pointer wraps it and another type applied to one becomes what it points to at its innermost;
  /// a function definition is applied as a pointer to it.
  [[nodiscard]] TypeSpec reconcile_applied_type(std::int64_t original, const TypeSpec& type, bool stack_pointers);
  /// CreateDataInStructureCmd: a type applied to a member of the structure or union data
  /// at `top` (the member at `path`) changes the type, Structure.replace at its ordinal (its name
  /// and comment gone, as replace(index, dt, length) has them), clearComponent for undefined, a
  /// union's member put in its place with its name and comment kept. With `length`,
  /// CreateDataInStructureBackgroundCmd: the members over that many bytes cleared and the type
  /// repeated over them (a string as the rest).
  [[nodiscard]] Result<void> create_data_in_structure(program::Address top, const std::vector<int>& path, const TypeSpec& type, listing::ListingModel& model,
                                                      std::optional<int> length = std::nullopt, bool stack_pointers = false);
  /// ProgramDB.setEffectiveImageBase: what image-base-relative data's references count from until
  /// it's cleared (none: the program's image base).
  void set_effective_image_base(std::optional<program::Address> base) { effective_image_base_ = base; }
  [[nodiscard]] program::Address effective_image_base() const { return effective_image_base_ ? *effective_image_base_ : program_->image_base(); }
  /// Whether create_data would find room at an address (memory there, nothing defined in the way),
  /// or apply_data with `clear` would, as its failure if not; nothing written.
  [[nodiscard]] Result<void> check_data_room(program::Address at, const TypeSpec& type, listing::ListingModel& model, std::optional<int> length = std::nullopt,
                                             ClearData clear = ClearData::None);
  /// DataUtilities.createData: as create_data, but data that's the same type already stays, and
  /// `clear` says what in the way may go.
  [[nodiscard]] Result<void> apply_data(program::Address at, const TypeSpec& type, listing::ListingModel& model, ClearData clear,
                                        std::optional<int> length = std::nullopt);
  /// apply_data's checks (create_data's for ClearData::None) alone, for a type of `length` bytes
  /// called `name` that isn't resolved yet: Java resolves a type only once its data has room.
  /// `same` says whether the data there, of a stored type, is of the type already. Its failure if
  /// not; nothing written.
  [[nodiscard]] Result<void> check_apply_data(program::Address at, int length, std::string_view name, listing::ListingModel& model, ClearData clear,
                                              const std::function<bool(std::int64_t)>& same);

  /// Instruction.setFlowOverride, by ordinal: NONE, BRANCH, CALL, CALL_RETURN, RETURN.
  [[nodiscard]] Result<void> set_flow_override(program::Address at, int flow_override, listing::ListingModel& model);
  /// Instruction.setFallThrough; `to` none stops it falling through. Its default clears the override.
  [[nodiscard]] Result<void> set_fall_through(program::Address at, std::optional<program::Address> to, listing::ListingModel& model);
  /// Instruction.clearFallThroughOverride: back to where it falls by itself.
  [[nodiscard]] Result<void> clear_fall_through_override(program::Address at);
  /// Instruction.setLengthOverride: `length` is what's left of it, 0 or its full length for none.
  [[nodiscard]] Result<void> set_length_override(program::Address at, int length, listing::ListingModel& model);
  /// ClearCmd: what a range holds, by kind.
  [[nodiscard]] Result<void> clear(const program::AddressSet& view, const ClearOptions& options, listing::ListingModel& model);
  /// An option of the program, in Ghidra's "Property Table": `type` is an OptionType ordinal.
  [[nodiscard]] Result<void> set_option(std::string_view list, std::string_view name, int type, const std::string& value);
  [[nodiscard]] Result<void> remove_option(std::string_view list, std::string_view name);
  /// Data.setLong: one setting of the data at an address. None clears it.
  [[nodiscard]] Result<void> set_data_setting(program::Address at, std::string_view name, std::optional<std::int64_t> value);
  /// An instance setting at `at` (getDataSettingsAddress's), a number or a string, or cleared.
  [[nodiscard]] Result<void> set_data_setting_value(program::Address at, std::string_view name, const std::optional<std::variant<std::int64_t, std::string>>& value);
  /// Translate Strings (TranslationSettingsDefinition): `text` as the translation of the
  /// string at `at` (the StringTranslations map), shown by its "translated" setting where
  /// `settings_at` keeps it (setTranslatedValue, setShowTranslated); none takes the translation
  /// off and the setting with it (ClearTranslationAction). Either way the deprecated
  /// "translation" setting of the data at `at` goes.
  [[nodiscard]] Result<void> set_translation(program::Address at, program::Address settings_at, const std::optional<std::string>& text);
  /// setShowTranslated: the string's translation shown, or its original.
  [[nodiscard]] Result<void> show_translation(program::Address settings_at, bool shown);
  /// A type's default Settings.setLong (DataTypeSettingsDB): one setting of the stored type `id`.
  /// None clears it.
  [[nodiscard]] Result<void> set_type_setting(std::int64_t id, std::string_view name, std::optional<std::int64_t> value);
  /// StructConverter.setEndian: the Endian setting of the data's components, and of their
  /// components' components.
  [[nodiscard]] Result<void> set_endian(program::Address at, bool big);
  /// SetColorCommand: `rgba` as Java's Color.getRGB gives it. None takes the color off.
  [[nodiscard]] Result<void> set_color(const program::AddressSet& view, std::optional<std::int32_t> rgba);
  /// A user property map's value at an address, made with the map if it's new. CodeUnit.setProperty,
  /// which `value` is an int, a long, a string or nothing for, by its `kind`.
  [[nodiscard]] Result<void> set_property(program::Address at, const program::PropertyValue& value);
  [[nodiscard]] Result<bool> remove_property(program::Address at, std::string_view map);
  /// A whole property map (removePropertyMap: false where there's none), or its values in a range.
  [[nodiscard]] Result<bool> remove_property_map(std::string_view map);
  [[nodiscard]] Result<void> remove_property_range(std::string_view map, program::Address first, program::Address last);
  /// A user property map's value at an address, as it is now: none where the map or the value
  /// isn't there. Void maps' values have no number or text.
  [[nodiscard]] Result<std::optional<program::PropertyValue>> property(program::Address at, std::string_view map);
  /// ProgramContext.setRegisterValue, of the context register: what it sets, over what's there.
  [[nodiscard]] Result<void> set_context_value(const program::Register& base, program::Address first, program::Address last, const program::ContextValue& value);
  /// CodeManager.checkContextWrite: a change of the processor context register, or a field
  /// of it, over a range an instruction holds or starts in is refused (Errc::Locked), as Ghidra's
  /// ContextChangeException: the instruction was read with the context it had. Laying an
  /// instruction down writes its own context, as Ghidra's creatingInstruction allows. Checked
  /// against the listing model in use (use_model); with none, nothing is refused.
  [[nodiscard]] Result<void> check_context_write(const program::Register& base, program::Address first, program::Address last) const;
  /// ProgramContext.setValue: a register's value over a range, or clearing it.
  [[nodiscard]] Result<void> set_register_value(std::string_view name, program::Address first, program::Address last, std::optional<std::uint64_t> value);
  /// ProgramContext.setRegisterValue of a RegisterValue as it's stored (the base register's mask
  /// for the register, then its value, each the base's width): its set bits over the range's.
  [[nodiscard]] Result<void> set_register_bits(std::string_view name, program::Address first, program::Address last, std::span<const std::uint8_t> bytes);

  // Memory. A block's name, comment and permissions, its bytes, and the map itself.
  /// The block starting at `start`, for blocks that share a name (Mach-O's sections and segments).
  [[nodiscard]] Result<void> set_block_at(program::Address start, const std::optional<std::string>& new_name, const std::optional<std::string>& comment,
                                          std::optional<std::uint8_t> flags, const std::optional<std::string>& source);
  [[nodiscard]] Result<void> set_block_record(const program::MemoryBlock& block, const std::optional<std::string>& new_name, const std::optional<std::string>& comment,
                                              std::optional<std::uint8_t> flags, const std::optional<std::string>& source);
  [[nodiscard]] Result<void> set_block(std::string_view name, const std::optional<std::string>& new_name, const std::optional<std::string>& comment, std::optional<std::uint8_t> flags,
                                      const std::optional<std::string>& source = std::nullopt);
  /// `fill` makes it initialized, with that byte throughout.
  /// The segment a block in a segmented space keeps (MemoryMapDBAdapterV3's segment column):
  /// a loader's, where its address isn't the flat one's default (MzLoader's CODE_n blocks).
  [[nodiscard]] Result<void> set_block_segment(program::Address start, std::uint32_t segment);
  [[nodiscard]] Result<void> create_block(std::string_view name, program::Address start, std::uint64_t length, std::optional<std::uint8_t> fill, bool overlay = false);
  /// Memory.createFileBytes (FileBytesAdapterV0): `bytes`, which came from `file_offset` in the
  /// file, in chained buffers of at most a billion bytes, each with a layered buffer over it that
  /// what's written later goes to. Gives the new file bytes' id.
  [[nodiscard]] Result<std::int64_t> create_file_bytes(std::string_view name, std::int64_t file_offset, std::span<const std::byte> bytes);
  /// Memory.createInitializedBlock over file bytes, from `offset` in them; with `overlay` in a space
  /// of its own. Gives where the block starts, which an overlay moves.
  [[nodiscard]] Result<program::Address> create_file_block(std::string_view name, program::Address start, std::int64_t file_bytes,
                                                           std::uint64_t offset, std::uint64_t length, bool overlay);
  /// Memory.createInitializedBlock from a stream: `bytes` in buffers of the block's own; with
  /// `overlay` in a space of its own. Gives where the block starts.
  [[nodiscard]] Result<program::Address> create_block_from_bytes(std::string_view name, program::Address start, std::span<const std::byte> bytes,
                                                                 bool overlay);
  /// Bytes written at an offset into a block being made.
  struct BlockRun {
    std::uint64_t offset = 0;
    std::span<const std::byte> bytes;
  };
  /// The same from a stream that gives `fill` but where `runs` say, the later ones last: a block
  /// of `length` bytes whose content never has to be held all at once.
  [[nodiscard]] Result<program::Address> create_block_from_runs(std::string_view name, program::Address start, std::uint64_t length, std::uint8_t fill,
                                                                std::span<const BlockRun> runs, bool overlay);
  /// RelocationTable.add: a record of what a relocation did; `status` is Relocation.Status's value.
  [[nodiscard]] Result<void> add_relocation(program::Address at, int status, int type, const std::optional<std::vector<std::int64_t>>& values,
                                            int length, const std::optional<std::string>& symbol,
                                            const std::optional<std::vector<std::byte>>& bytes = std::nullopt);
  /// Memory.convertToInitialized: the uninitialized block starting at `start` gets bytes of `fill`.
  [[nodiscard]] Result<void> convert_to_initialized(program::Address start, std::uint8_t fill);
  /// The flags of the block starting at `start` (MemoryBlockDB: read 4, write 2, execute 1 …).
  [[nodiscard]] Result<void> set_block_flags(program::Address start, std::uint8_t flags);
  /// Memory.split of the block holding `at`.
  [[nodiscard]] Result<void> split_block_at(program::Address at);
  /// AddressSetPropertyMap.add (Program.CODE_MAP_NAME …), the map made on first use.
  [[nodiscard]] Result<void> add_to_address_set_map(std::string_view map, program::Address first, program::Address last);
  /// ExternalManager.setExternalPath, or for UNKNOWN addExternalLibraryName: the library's symbol id.
  [[nodiscard]] Result<std::int64_t> add_external_library(std::string_view name, const std::optional<std::string>& path, int source);
  /// ExternalManager.setLibraryOrdinal: the library's place in the search order, the others
  /// renumbered (<EXTERNAL> stays first and keeps its place).
  [[nodiscard]] Result<void> set_library_ordinal(std::string_view name, int ordinal);
  /// ExternalManager.removeExternalLibrary: an empty library removed; one with locations refused.
  [[nodiscard]] Result<void> remove_external_library(std::string_view name);
  /// Expand Block Up (`start`) or Down (`end`): ExpandBlockCmd's new block like it, made in one
  /// step; join_expansion joins them in the next (the new block is known to the program only once
  /// a step ends).
  struct Expansion {
    program::Address block;  ///< the block's start, as it was
    program::Address added;  ///< the new block's
    std::string name;
    bool up = false;
  };
  [[nodiscard]] Result<Expansion> expand_block(program::Address at, std::optional<program::Address> start, std::optional<program::Address> end);
  [[nodiscard]] Result<void> join_expansion(const Expansion& expansion);
  /// Program.renameOverlaySpace.
  [[nodiscard]] Result<void> rename_overlay_space(std::string_view old_name, std::string_view new_name);
  /// MemoryBlockUtils.setBlockAttributes for the block starting at `start`.
  [[nodiscard]] Result<void> set_block_attributes(program::Address start, const std::optional<std::string>& comment,
                                                  const std::optional<std::string>& source, std::uint8_t flags);
  /// MemoryBlockUtils.adjustFragment: the fragment holding `at` takes `name`, in every tree. A name
  /// taken in a tree leaves that tree as it is, as Java's warning does.
  [[nodiscard]] Result<void> rename_fragments_at(program::Address at, std::string_view name);
  /// ElfProgramBuilder.joinProgramTreeFragments: in every tree, the fragment at `second` moves into
  /// the one at `first` (ProgramFragment.move), and goes from its parents once empty.
  [[nodiscard]] Result<void> join_block_pair(const program::MemoryBlock* a, const program::MemoryBlock* b);
  [[nodiscard]] Result<void> join_fragments(program::Address first, program::Address second);
  /// DataDirectory.createFragment: in the default (first) tree, the root's fragment `name`, made
  /// last if it has none, takes the range from the fragments holding it (ModuleManager.move).
  /// Fails for a name another fragment or module has, or a range not all in memory.
  [[nodiscard]] Result<void> move_to_fragment(std::string_view name, program::Address first, program::Address last);
  /// ProgramModule.createModule, Group.setName, ProgramModule.reparent, ProgramModule.removeChild
  /// (a fragment's, deleted with its last parent once empty), ProgramModule.createFragment and
  /// ProgramModule.add (a group linked under another module too), in the tree of that name or the
  /// default one. A module is named; none is the root.
  [[nodiscard]] Result<void> create_tree_module(std::string_view name, const std::optional<std::string>& parent,
                                                const std::optional<std::string>& tree = std::nullopt);
  /// Group.setName, in the tree named (the default one if none). The root's name is the
  /// program's (ModuleDB.setName): renaming it renames the program (rename_program).
  [[nodiscard]] Result<void> rename_tree_group(std::string_view name, std::string_view new_name, const std::optional<std::string>& named = std::nullopt);
  [[nodiscard]] Result<void> reparent_tree_group(std::string_view name, const std::optional<std::string>& from, const std::optional<std::string>& to,
                                                 const std::optional<std::string>& named = std::nullopt);
  /// ProgramDB.setName: the stored Program Name, and every tree's root (TreeManager.setProgramName).
  /// The project's file keeps its name, as Ghidra's does.
  [[nodiscard]] Result<void> rename_program(std::string_view new_name);
  [[nodiscard]] Result<void> remove_tree_child(std::string_view name, const std::optional<std::string>& parent,
                                               const std::optional<std::string>& tree = std::nullopt);
  /// TreeManager.renameTree: the tree's name, not its modification number.
  [[nodiscard]] Result<void> rename_tree(std::string_view name, std::string_view new_name);
  /// Group.setComment on a module or fragment of the tree named (the default one if none).
  [[nodiscard]] Result<void> set_tree_group_comment(std::string_view name, const std::optional<std::string>& comment,
                                                    const std::optional<std::string>& tree = std::nullopt);
  /// ProgramModule.moveChild: a child of the module (the root for none) put at `index` of its order.
  [[nodiscard]] Result<void> move_tree_child(std::string_view name, int index, const std::optional<std::string>& parent,
                                             const std::optional<std::string>& tree = std::nullopt);
  /// MergeFolderCmd: a module's children moved to its parent `parent` (the root for none), the
  /// module then removed from every parent.
  [[nodiscard]] Result<void> merge_tree_module(std::string_view name, const std::optional<std::string>& parent,
                                               const std::optional<std::string>& tree = std::nullopt);
  [[nodiscard]] Result<void> create_fragment_in(std::string_view name, const std::optional<std::string>& module,
                                                const std::optional<std::string>& tree = std::nullopt);
  [[nodiscard]] Result<void> link_tree_group(std::string_view name, const std::optional<std::string>& parent,
                                             const std::optional<std::string>& tree = std::nullopt);
  /// TreeManager.removeTree: the tree's record and its tables gone; false if there's none so named.
  [[nodiscard]] Result<bool> remove_tree(std::string_view name);
  /// TreeManager.createRootModule: a tree of that name with its root module (named for the program)
  /// and a fragment for each memory block; DuplicateNameException's message if there's one so named.
  /// With `if_none`, only if the program has no trees at all (ProgramXmlMgr.createDefaultTree).
  [[nodiscard]] Result<bool> create_tree(std::string_view name, bool if_none);
  /// The tree of that name (TreeManager.getRootModule's), or the default (first) one for none.
  [[nodiscard]] Result<std::int64_t> tree_named(const std::optional<std::string>& name);
  /// ProgramFragment.move on the fragment of that name, wherever it is in the default tree.
  [[nodiscard]] Result<void> move_into_fragment(std::string_view name, program::Address first, program::Address last,
                                               const std::optional<std::string>& tree = std::nullopt);
  [[nodiscard]] Result<void> move_range_to(std::int64_t tree, std::int64_t fragment, program::Address first, program::Address last);
  [[nodiscard]] Result<std::int64_t> default_tree();
  [[nodiscard]] Result<std::optional<std::int64_t>> tree_group(std::int64_t tree, std::string_view name);
  /// ProgramModule.getIndex(name) != -1: whether the module (the root for none) has a child so named.
  [[nodiscard]] Result<bool> tree_has_child(std::int64_t tree, const std::optional<std::string>& module, std::string_view name);
  [[nodiscard]] Result<std::int64_t> tree_module(std::int64_t tree, const std::optional<std::string>& name);
  /// createByteMappedBlock, or createBitMappedBlock: what it shows lies at `mapped`.
  [[nodiscard]] Result<void> create_mapped_block(std::string_view name, program::Address start, std::uint64_t length, program::Address mapped, bool bits, bool overlay);
  /// Program.setImageBase. Everything moves with it, so what shows the program opens it again.
  [[nodiscard]] Result<void> set_image_base(program::Address base, const listing::ListingModel& model);
  /// One patch, one step's worth: the bytes written at `at`, the code under them taken off
  /// and disassembled again as `options` say, and its record kept with those it overlaps. Inside
  /// step(); what D runs after it is the caller's.
  [[nodiscard]] Result<PatchResult> patch(program::Address at, std::span<const std::byte> bytes, listing::ListingModel& model, const PatchOptions& options = {});
  /// Patch Data's apply: a value's new bytes (program::encode_value's) written over the data
  /// at `at`, `length` bytes of `type`, one step's worth. The same length is written over, a patch
  /// that leaves the data be; another length clears what the new bytes overlap, writes them and
  /// makes data of `type` behind typedefs over them, as Ghidra does. `in_composite` (a member of a
  /// structure, union or array) refuses another length, which would clear the whole of it. The
  /// patch is recorded as `options` say; its code is Refuse whatever they say.
  [[nodiscard]] Result<PatchResult> edit_value(program::Address at, int length, std::int64_t type, bool in_composite, std::span<const std::byte> bytes,
                                               listing::ListingModel& model, PatchOptions options = {});
  /// Memory as this step has it: the program's bytes with what the step has written over them.
  [[nodiscard]] Result<void> bytes_now(program::Address at, std::span<std::byte> out) const;
  /// `force` is for what takes the instruction out of the way itself.
  [[nodiscard]] Result<void> write_bytes(program::Address at, std::span<const std::byte> data, const listing::ListingModel& model, bool force = false);
  /// InstructionStasher's saved instruction: what goes back once the bytes under it are read again.
  struct StashedInstruction {
    program::Address at;
    int prototype = 0, flags = 0;
    bool in_delay_slot = false;
    std::vector<program::Reference> references;
  };
  /// RelocationFixupCommand, on a program opened at its new base: what relocations put in memory
  /// moves by as much as the base did. What can't be told gets a bookmark. Code it changes comes
  /// back to go through restore_instructions in a step of its own, once its bytes can be read.
  [[nodiscard]] Result<std::vector<StashedInstruction>> fix_relocations(program::Address old_base, program::Address new_base, listing::ListingModel& model);
  [[nodiscard]] Result<void> restore_instructions(const std::vector<StashedInstruction>& stashed, listing::ListingModel& model);
  [[nodiscard]] Result<void> split_block(std::string_view name, program::Address at);
  /// The block found, which may share its name with others.
  [[nodiscard]] Result<void> split_block(const program::MemoryBlock& block, program::Address at);
  /// MemoryMapDB.moveBlock: the block and everything in it, to start at `to`.
  [[nodiscard]] Result<void> move_block(std::string_view name, program::Address to, listing::ListingModel& model);
  [[nodiscard]] Result<void> join_blocks(std::string_view one, std::string_view two);
  /// The same, of the blocks that start at those addresses.
  [[nodiscard]] Result<void> join_blocks_at(program::Address one, program::Address two);
  [[nodiscard]] Result<void> remove_block(std::string_view name, listing::ListingModel& model);

  // Comments. A comment of nothing removes it.
  [[nodiscard]] Result<void> set_comment(program::Address address, CommentKind kind, std::optional<std::string> text);
  /// The comment of a kind at an address as it is now, this step's changes included.
  [[nodiscard]] Result<std::optional<std::string>> comment(program::Address address, CommentKind kind);
  /// CodeUnit.getComment of the code unit a comment at `address` is kept on (the instruction over
  /// it, the innermost data component there): its comment, or for data with no EOL comment its
  /// component definition's (ListingModel::component_comment_at).
  [[nodiscard]] Result<std::optional<std::string>> unit_comment(program::Address address, CommentKind kind, const listing::ListingModel& model);

  // Bookmarks.
  /// BookmarkManager.setBookmark.
  [[nodiscard]] Result<void> set_bookmark(program::Address address, std::string_view type, std::string_view category, std::string_view comment);
  /// BookmarkManager.getBookmark(address, type, category)'s comment as it is now; none for none.
  [[nodiscard]] Result<std::optional<std::string>> bookmark_comment(program::Address address, std::string_view type, std::string_view category);
  /// False if there's no such bookmark.
  [[nodiscard]] Result<bool> remove_bookmark(program::Address address, std::string_view type, std::string_view category);

  /// DataTypeDB.setCategoryPath: a named type moved to the category at `path`, made if need be,
  /// its pointers and arrays following it. A type of its name there already is Java's
  /// DuplicateNameException, in its words.
  [[nodiscard]] Result<void> move_type(std::int64_t id, const std::vector<std::string>& path);
  /// DataTypeDB.setName: a pointer's, an array's or a built-in's stays its own.
  [[nodiscard]] Result<void> set_type_name(std::int64_t id, const std::string& name);
  /// DataTypeDB.setCategoryPath: move_type, the manager's change time noted (dataTypeMoved).
  [[nodiscard]] Result<void> set_type_category(std::int64_t id, const std::vector<std::string>& path);
  /// DataTypeDB.setNameAndCategory: a stored type's name and category at once, only the new place
  /// checked (by way of a name free in both).
  [[nodiscard]] Result<void> set_type_name_and_category(std::int64_t id, const std::string& name, const std::vector<std::string>& path);
  /// CategoryDB.moveDataType: a stored type moved to the category at `path` (made if need be).
  /// Where a type of its name is, the handler decides: the moved one replaces it, takes its place
  /// (replaced by it), or is renamed .conflict. Pointers, arrays and built-ins as set_type_category.
  [[nodiscard]] Result<void> move_type_to(std::int64_t id, const std::vector<std::string>& path, ConflictHandler handler);
  /// DataTypeTreeCopyMoveTask.copyDataType within this manager: DataType.copy of the stored type
  /// (an identity of its own), named Copy_N_of_ where it's copied into its own category, added to
  /// the category at `path` (addDataType) with the handler. What it resolved to.
  /// Category.copyCategory copies without the Copy_N_of_ name (`as_copy` false).
  [[nodiscard]] Result<std::int64_t> copy_type_to(std::int64_t id, const std::vector<std::string>& path, ConflictHandler handler, bool as_copy = true);
  /// CategoryDB.addDataType of a type from outside: cloned into the category at `path` where it's
  /// of another category, then resolved with the handler. What it resolved to.
  [[nodiscard]] Result<std::int64_t> add_type_to(const std::vector<std::string>& path, const DataTypePtr& type, ConflictHandler handler);
  /// DataTypeManager.remove: false where it isn't the manager's; else it goes, with what can't be
  /// without it (its pointers, arrays and typedefs), its uses elsewhere BAD or undefined.
  [[nodiscard]] Result<bool> remove_type(std::int64_t id);
  /// Merge Data Types (MergeDataTypeAction): `from`, a program's enum, union or structure,
  /// merged into `to` of the same kind by Ghidra's rules (DataTypeUtilities.getMerger). The merged
  /// type, its warnings, and the conflicts that refuse it: Ghidra stops at the first; with
  /// `all_conflicts` a structure's are all found (StructureMerger's terminateOnError off).
  struct TypeMergeResult {
    DataTypePtr merged;
    std::vector<std::string> warnings, conflicts;
  };
  [[nodiscard]] Result<TypeMergeResult> preview_type_merge(std::int64_t to, std::int64_t from, bool all_conflicts);
  /// performMerge: `to` takes the merge's definition, then `from` is replaced by it everywhere;
  /// refused with the first conflict. The warnings.
  [[nodiscard]] Result<std::vector<std::string>> merge_types(std::int64_t to, std::int64_t from);
  /// DataTypeManager.replaceDataType: `existing`'s users given `replacement` (put in existing's
  /// category and resolved if it isn't the manager's yet), `existing` gone; the replacement's id.
  [[nodiscard]] Result<std::int64_t> replace_type(std::int64_t existing, const TypeSpec& replacement, bool update_category);
  /// Category.removeCategory of the category at `path`: false where there's none.
  [[nodiscard]] Result<bool> remove_category(const std::vector<std::string>& path);
  /// DataType.setDescription: a composite's or an enum's; a built-in refuses, the rest have none.
  [[nodiscard]] Result<void> set_type_description(std::int64_t id, const std::optional<std::string>& description);

  // Sync with a source archive (DataTypeSynchronizer). `source` is the archive's types as
  // its own manager has them; a commit is two steps, this program's (or archive's) first.
  /// updateAssumingTransactionsOpen (Update and Revert): the source's type resolved here with the
  /// replace handler, named and described as there, its change times its own. Its id here.
  [[nodiscard]] Result<std::int64_t> sync_update(std::int64_t id, const program::DataTypeManager& source);
  /// commitAssumingTransactionsOpen, the source archive's side: the client's type resolved here
  /// with the replace handler, named and described as there, its change time the client's.
  [[nodiscard]] Result<std::int64_t> sync_commit_from(const program::DataTypeManager& client, std::int64_t client_id);
  /// The client's side of a commit, after associate_type: its last change in its source its last change.
  [[nodiscard]] Result<void> sync_mark_committed(std::int64_t id);
  /// DataTypeManagerDB.associateDataTypeWithArchive: the type and what it holds, those of this
  /// manager's own, given the archive as their source, their change times now. Given the archive's
  /// own SourceArchive (Associate With Archive) a type already taken from an archive is left as it
  /// is, SourceArchiveDB being equal only to itself; given this manager's record of it (`record`,
  /// as a commit gives it) a type taken from it has what it holds associated too.
  [[nodiscard]] Result<void> associate_type(std::int64_t id, const SourceArchive& archive, bool record = false);
  /// DataTypeSyncInfo.syncTimes: its change times its source's type's.
  [[nodiscard]] Result<void> sync_times(std::int64_t id, const program::DataTypeManager& source);
  /// DataTypeManagerDB.disassociate: no source archive, and an identity of its own.
  [[nodiscard]] Result<void> disassociate_type(std::int64_t id);
  /// DataTypeSynchronizer.markSynchronized: the archive's record here not dirty, its last sync time
  /// the archive's last change.
  [[nodiscard]] Result<void> mark_synchronized(const program::DataTypeManager& source);
  /// DataTypeSyncInfo.hasChange: the archive has no such type, or its name (but for a .conflict
  /// suffix), description or definition differs from this one's.
  [[nodiscard]] Result<bool> sync_has_change(std::int64_t id, const SyncIndex& source);
  /// DataTypeSynchronizer.reSyncOutOfSyncInTimeOnlyDataTypes: the types out of sync only by their
  /// times synced, and the archive marked synchronized if no other is. How many were synced.
  [[nodiscard]] Result<int> sync_clean(const program::DataTypeManager& source);
  /// DataTypeSynchronizer.reSyncDataTypes (Refresh Sync Indicators): sync_clean, then each type in
  /// sync by its times that differs made a conflict (its last change in its source 0), and if any,
  /// the archive's record dirty with no last sync. How many were made conflicts.
  [[nodiscard]] Result<int> sync_refresh(const program::DataTypeManager& source);
  /// DataTypeManagerDB.removeSourceArchive: each type still taken from it disassociated, then its
  /// record gone.
  [[nodiscard]] Result<void> remove_source_archive(std::int64_t archive_id);
  /// SourceArchive.setName (Update Source Archive Names).
  [[nodiscard]] Result<void> rename_source_archive(std::int64_t archive_id, const std::string& name);
  /// StandAloneDataTypeManager.setProgramArchitecture(language, compiler spec, TRANSLATE), or with
  /// none clearProgramArchitecture: an archive's language and compiler spec, its variable storage
  /// table, its data organization as DataOrganizationImpl.save keeps it and, where that changed,
  /// its composites laid out again under it (doCompositeFixup); then its own sync time. Variable
  /// storage isn't translated: an archive that has some refuses another language.
  /// `clear` is LanguageUpdateOption.CLEAR: what the architecture made goes first.
  [[nodiscard]] Result<void> set_archive_architecture(const std::optional<ArchiveArchitecture>& architecture, bool clear = false);
  /// ProgramDB.setLanguage with the language it has and another of its compiler specs:
  /// ProgramCompilerSpec.resetProgramOptions (the Decompiler's Prototype Evaluation and Output
  /// Language back to their defaults, every Specification Extension gone), the data organization
  /// the pair has with the composites laid out again where it changed (languageChanged), the
  /// processor's blocks and labels put right (applyPSpecFixups), and the Compiler Spec ID. The
  /// in-memory program takes the spec; what's open on it is to be opened again. What the fixups
  /// logged goes to `notes`. A program whose language version isn't the installed one is refused:
  /// Ghidra disassembles it all again, which is its upgrade's.
  [[nodiscard]] Result<void> set_compiler_spec(const std::string& compiler_spec_id, const listing::ListingModel& model, std::vector<std::string>* notes = nullptr);
  /// ProgramDB.setLanguage's first half, on the program under its old language
  /// with `translator` (another language), or none (the installed version of its own language):
  /// the code recorded and its instructions, prototypes and their context deleted; the compiler
  /// spec's stored options reset; the address map's, overlays', variable storage's, return
  /// storage's and external addresses' spaces and registers translated; each register's stored
  /// values moved to its new register (translated, or dropped); the bad instruction and
  /// unimplemented p-code bookmarks gone; and the Program rows naming the new language and
  /// `compiler`, so that the program opens under it. Its second half is the re-disassembly
  /// (DisassembleOptions::redisassembly) and finish_language_change.
  [[nodiscard]] Result<RecordedCode> begin_language_change(const program::LanguageTranslator* translator, const lang::LanguageDescription& language,
                                                           const std::string& compiler, listing::ListingModel& model, std::vector<std::string>* notes);
  /// Its end, on the program opened again under the new language once its code is disassembled
  /// again: the data organization (DataTypeManager.languageChanged) and the pspec's fixups.
  [[nodiscard]] Result<void> finish_language_change(const listing::ListingModel& model, std::vector<std::string>* notes);
  /// LanguageFixupUtil.applyPSpecFixups: each of the processor's default memory blocks made or
  /// put right (MemoryBlockDefinition.fixupBlock), its default labels in them made where missing
  /// and moved where imported elsewhere in them, and imported labels in its blocks outside the
  /// default spaces that it no longer defines removed.
  [[nodiscard]] Result<void> apply_pspec_fixups(const listing::ListingModel& model, std::vector<std::string>* notes = nullptr);
  /// DataTypeManager.createCategory: the category at `path`, made a parent at a time if need be.
  [[nodiscard]] Result<std::int64_t> create_category(const std::vector<std::string>& path);
  /// Category.setName of the category at `path`.
  [[nodiscard]] Result<void> rename_category(const std::vector<std::string>& path, const std::string& name);
  /// Category.moveCategory: the category at `path` into the one at `to`.
  [[nodiscard]] Result<void> move_category(const std::vector<std::string>& path, const std::vector<std::string>& to);
  /// Category.removeEmptyCategory of the category at `path` from its parent: false where there's no
  /// such category or it holds types or categories.
  [[nodiscard]] Result<bool> remove_empty_category(const std::vector<std::string>& path);

  /// Java code that holds a DB data type keeps the object after the type is deleted (its fields as
  /// they last were, isDeleted() true, no longer the manager's). With `keep`, each type deleted
  /// from here on is kept as it was just before, and resolving or viewing it by its id gives that,
  /// a type from outside (the C parser's tables hold such objects).
  void keep_deleted_types(bool keep) { keep_deleted_ = keep; }

  // Data types from outside the program.
  /// DataTypeManagerDB.resolve(type, handler): the program's id for `type`, made if need be with
  /// its source archive, universal id and times kept, or one there taken in its place. Inside step().
  [[nodiscard]] Result<std::int64_t> resolve(const DataTypePtr& type, ConflictHandler handler = ConflictHandler::Default);

  // Source files and the source map (SourceFileManagerDB), whose tables come with the first of
  // each. A file is known by its path, id type and identifier (SourceFile.equals), as
  // program::SourceFile::make gives them; its `id` isn't read.
  /// SourceFileManager.addSourceFile: false if the program has it already.
  [[nodiscard]] Result<bool> add_source_file(const program::SourceFile& file);
  /// removeSourceFile: its entries go with it. False if the program doesn't have it.
  [[nodiscard]] Result<bool> remove_source_file(const program::SourceFile& file);
  /// addSourceMapEntry: `length` bytes from `base`, all in memory, came from `line` of `file`.
  /// The same entry again stays as it is. Another can share its base only at the same length, and
  /// none may overlap it; the refusals are Java's, in its words.
  [[nodiscard]] Result<void> add_source_map_entry(const program::SourceFile& file, std::int64_t line, program::Address base, std::int64_t length);
  /// removeSourceMapEntry: the first entry of the file, line and length from `base` on, which as
  /// Java looks may be at a later address. False if there's none.
  [[nodiscard]] Result<bool> remove_source_map_entry(const program::SourceFile& file, std::int64_t line, program::Address base, std::int64_t length);
  /// transferSourceMapEntries: `from`'s entries become `to`'s, each added before it's removed.
  /// Whole or not at all, where Java keeps those before one it can't add.
  [[nodiscard]] Result<void> transfer_source_map_entries(const program::SourceFile& from, const program::SourceFile& to);

 private:
  /// CreateFunctionCmd.createFunction: create_function_at's one try.
  [[nodiscard]] Result<std::int64_t> create_function_once(program::Address entry, listing::ListingModel& model, std::vector<program::Address>& referring);
  /// create_function_with_body's one try.
  [[nodiscard]] Result<std::optional<std::int64_t>> create_function_with_body_once(program::Address entry, const program::AddressSet& body,
                                                                                  listing::ListingModel& model);
  friend class detail::Disassembler;
  friend class detail::Resolver;
  friend class TypeMaker;
  friend class ValuePreview;  // a dynamic type's length, measured as data_length measures it
  [[nodiscard]] const program::MemoryBlock* block_named(std::string_view name) const;
  [[nodiscard]] Result<void> check_block_name(std::string_view name) const;
  [[nodiscard]] Result<void> check_block_range(program::Address start, std::uint64_t length, const program::MemoryBlock* except) const;
  [[nodiscard]] static std::int32_t new_block_segment(program::Address start);
  [[nodiscard]] Result<void> note_block_range(program::Address first, program::Address last);
  [[nodiscard]] Result<program::Address> create_overlay_space(std::string_view name, program::Address start, std::uint64_t length);
  [[nodiscard]] Result<void> add_block_to_trees(std::string_view name, program::Address first, program::Address last);
  [[nodiscard]] Result<void> bump_tree(std::int64_t tree);
  [[nodiscard]] Result<void> add_block_to_tree(std::int64_t tree, std::string_view name, program::Address first, program::Address last);
  [[nodiscard]] Result<std::optional<program::Address>> add_external_function(std::string_view name, int source, std::optional<program::Address> memory = std::nullopt);
  [[nodiscard]] Result<std::optional<std::int64_t>> external_function_at(program::Address memory);
  [[nodiscard]] Result<void> add_external_function_data(std::int64_t id);
  [[nodiscard]] Result<std::int64_t> external_library(int source);
  /// ExternalManagerDB.addExternalLibraryName: the library of that name as it is, else made.
  [[nodiscard]] Result<std::int64_t> external_library_named(std::string_view name, int source);
  /// CreateThunkFunctionCmd.getThunkedExternalFunctionAddress.
  [[nodiscard]] Result<std::optional<program::Address>> thunked_external_address(program::Address entry, listing::ListingModel& model);
  /// CreateFunctionCmd.resolveThunk: makes a thunk of `entry` if that's what it is.
  [[nodiscard]] Result<std::optional<std::int64_t>> resolve_thunk(program::Address entry, const program::AddressSet* body, listing::ListingModel& model, std::vector<program::Address>& referring, bool side_effects_matter = true);
  [[nodiscard]] Result<bool> same_definition(std::int64_t id, std::string_view prototype);
  [[nodiscard]] Result<void> add_data_references(program::Address at, const TypeSpec& type, listing::ListingModel& model);
  /// AndroidElfRelocationTableDataType's offsets' references (CodeManager.addDataReferences).
  [[nodiscard]] Result<void> add_android_references(program::Address at);
  /// PEx64UnwindInfoDataType's ImageBaseOffset32 components' references.
  [[nodiscard]] Result<void> add_unwind_info_references(program::Address at);
  /// CodeManager.exceedsLimitOn64BitAddressSegments, over one data item's references.
  [[nodiscard]] static bool exceeds_segment_limit(std::set<std::uint64_t>& segments, const program::Address& to);
  /// A MemBuffer from `at`.
  [[nodiscard]] program::ByteAt memory_reader(program::Address at) const;
  [[nodiscard]] Result<void> add_moved_references(program::Address from, program::Address to, std::uint64_t length, listing::ListingModel& model);
  [[nodiscard]] Result<bool> has_reference(program::Address from, program::Address to, int op);
  /// ProgramDB.moveAddressRange, last manager first.
  [[nodiscard]] Result<void> move_range(program::Address from, program::Address to, std::uint64_t length, listing::ListingModel& model);
  [[nodiscard]] Result<void> move_symbols(program::Address from, program::Address to, std::uint64_t length, const listing::ListingModel& model);
  [[nodiscard]] Result<void> move_references(program::Address from, program::Address to, std::uint64_t length, const listing::ListingModel& model);
  [[nodiscard]] Result<void> fix_primary_symbols(const std::set<std::int64_t>& keys);
  [[nodiscard]] Result<void> move_keys(std::string_view table, program::Address from, program::Address to, std::uint64_t length);
  [[nodiscard]] Result<void> move_column(std::string_view table, int column, program::Address from, program::Address to, std::uint64_t length);
  /// SourceFileAdapter.getRecord(SourceFile): the record's key, if the program has the file.
  [[nodiscard]] Result<std::optional<std::int64_t>> source_file_key(const program::SourceFile& file);
  /// SourceFileManagerDB.deleteAddressRange and moveAddressRange: entries over the range's edges
  /// split there, what's within going or moving.
  [[nodiscard]] Result<void> delete_source_map(program::Address first, program::Address last);
  [[nodiscard]] Result<void> move_source_map(program::Address from, program::Address to, std::uint64_t length);
  [[nodiscard]] Result<int> instruction_flags(program::Address at);
  [[nodiscard]] Result<void> set_instruction_flags(program::Address at, int flags);
  [[nodiscard]] Result<void> clear_fall_through_refs(program::Address at, std::optional<program::Address> keep);
  [[nodiscard]] Result<void> clear_equates(const program::AddressSet& view);
  [[nodiscard]] Result<void> clear_table(std::string_view table, const program::AddressSet& view);
  [[nodiscard]] Result<void> remove_references_from(program::Address from, const std::set<int>& sources);
  [[nodiscard]] Result<void> add_length_override_fall(program::Address at);
  [[nodiscard]] Result<std::optional<program::Address>> length_override_fall(program::Address at);
  /// CodeManager.fallThroughChanged: a fall-through reference came, or `to` none, went.
  [[nodiscard]] Result<void> fall_through_changed(program::Address from, std::optional<program::Address> to, int op);
  [[nodiscard]] Result<int> prototype_id(std::span<const std::byte> bytes, program::Address at, const std::string& context, bool delay_slot, bool has_context);
  Editor(program::Program& program, std::filesystem::path item_dir, std::unique_ptr<db::Writer> writer);
  Editor(const compat::Profile& profile, std::string name, ArchiveKind kind, std::unique_ptr<db::Writer> writer);
  /// The profile's source and symbol types and reference types, as the constructors read them.
  void read_profile_ids();
  /// What's been read of the types after a step, undo or redo changed `changed`.
  void refresh_types(const db::Changes& changes);
  struct FunctionVariables;
  /// What the calling convention assigns a function.
  struct DynamicLayout {
    program::VariableStorage result;
    std::vector<program::VariableStorage> params;
    std::vector<NewVariable> autos;
  };
  struct NewType {
    int length = 0;
    std::int64_t category = 0;
    const compat::BuiltinType* builtin = nullptr;
    int alignment = 1;        ///< DataType.getAlignment
    int aligned_length = -1;  ///< DataType.getAlignedLength, if not the length
  };
  /// DataType.getAlignment and getAlignedLength of any id, made this step or read.
  [[nodiscard]] int id_alignment(std::int64_t id);
  [[nodiscard]] int id_aligned_length(std::int64_t id);
  struct TypeIndex {
    std::map<std::string, std::int64_t> builtins;
    /// Pointers by target, length and category; arrays by element, count, element length and
    /// category: CategoryDB finds them by name in their category, which is their target's.
    std::map<std::tuple<std::int64_t, int, std::int64_t>, std::int64_t> pointers;
    std::map<std::tuple<std::int64_t, int, int, std::int64_t>, std::int64_t> arrays;
    std::map<std::pair<std::int64_t, std::string>, std::int64_t> categories;  ///< by parent and name
    std::map<std::int64_t, std::pair<std::string, std::int64_t>> category_by_id;  ///< name and parent
    std::map<std::pair<std::int64_t, std::string>, std::int64_t> named;       ///< by category and name
    /// The .conflict names of a category's base name, as they came (CategoryDB's conflict map).
    std::map<std::pair<std::int64_t, std::string>, std::vector<std::pair<std::string, std::int64_t>>> conflicts;
    /// Every named type by its base name (.conflict taken off): its category and id.
    std::map<std::string, std::vector<std::pair<std::int64_t, std::int64_t>>> by_base;
  };
  /// A named type's place in the index, its .conflict name's too.
  void index_name(std::int64_t category, const std::string& name, std::int64_t id);
  // What resolve changes of a stored type's records (Resolver).
  [[nodiscard]] Result<void> rename_type(std::int64_t id, const std::string& name);
  [[nodiscard]] Result<void> set_type_times(std::int64_t id, std::int64_t last_change, std::optional<std::int64_t> source_sync);
  /// A composite's stored packing value and minimum alignment (getStoredPackingValue, getStoredMinimumAlignment); none for another kind.
  [[nodiscard]] Result<std::optional<std::pair<int, int>>> stored_layout(std::int64_t id);
  /// renameDataType and the description, as `other`'s type has them (sync).
  [[nodiscard]] Result<void> sync_name_and_description(std::int64_t id, const program::DataTypeManager& other, std::int64_t other_id);
  [[nodiscard]] Result<void> set_type_source(std::int64_t id, std::int64_t archive, std::int64_t universal_id);
  [[nodiscard]] Result<void> remove_components(std::int64_t composite);
  [[nodiscard]] Result<void> remove_parameters(std::int64_t definition);
  [[nodiscard]] Result<void> replace_enum_values(std::int64_t id, int length, const std::vector<DataType::EnumValue>& values);
  [[nodiscard]] Result<void> set_typedef_base(std::int64_t id, std::int64_t base);
  /// Whether data, a function's return or a variable has the type.
  [[nodiscard]] Result<bool> type_used_outside_types(std::int64_t id);
  /// ProgramDataTypeManager.replaceDataTypesUsed: the program's data, variables, external code
  /// labels and non-thunk functions' returns of a replaced type given its replacement
  /// (CodeManager, SymbolManager and FunctionManagerDB.replaceDataTypes).
  [[nodiscard]] Result<void> replace_type_uses(const std::map<std::int64_t, std::int64_t>& replacements);
  [[nodiscard]] Result<void> delete_type(std::int64_t id);
  /// A category's path as CategoryPath.getPath writes it.
  [[nodiscard]] std::string category_text(std::int64_t category);
  /// A stored type's name as Ghidra's getName gives it, from its records (and its parts').
  [[nodiscard]] Result<std::string> stored_type_name(std::int64_t id);
  /// updateLastChangeTime, and setDirtyFlag of `dirty`'s source archive.
  [[nodiscard]] Result<void> note_type_change(std::optional<std::int64_t> dirty);
  /// DataTypeManagerDB.remove of several, queued together before their users are told.
  [[nodiscard]] Result<bool> remove_types(const std::vector<std::int64_t>& ids);
  /// StructureDB's and UnionDB's dataTypeDeleted; the integers bit-fields keep go in `blocked`.
  [[nodiscard]] Result<void> components_deleted(std::int64_t composite, std::int64_t gone, const std::string& display, std::set<std::int64_t>& blocked);
  /// BitFieldDataType.getPrimitiveBaseDataType of a bit-field on `base`, as this manager has it.
  [[nodiscard]] Result<std::int64_t> bitfield_primitive(std::int64_t base);
  /// setLong, setString or clearSetting of a settings table's row: whether it changed.
  [[nodiscard]] Result<bool> write_setting(std::string_view table, std::string_view names, std::int64_t association, std::string_view name,
                                           const std::optional<std::variant<std::int64_t, std::string>>& value);
  /// The base a bit-field id names as BitFieldDBDataType reads it now (the rows as they are): a
  /// typedef whose base is an enum or an integer, an enum, or an integer built-in; none for
  /// anything else or one that's gone (Java then takes int, which no type is).
  [[nodiscard]] Result<std::optional<std::int64_t>> bitfield_base(std::int64_t bitfield);
  [[nodiscard]] Result<void> parameters_deleted(std::int64_t definition, std::int64_t gone, const std::string& display);
  /// DataTypeUtilities.checkValidReplacementDataType.
  [[nodiscard]] Result<void> check_replacement(const TypeSpec& type);
  /// A type's or component's settings rows.
  [[nodiscard]] Result<void> remove_settings(std::int64_t association);
  void forget_types();
  /// DataTypeManagerDB.compilerSpecChanged: `organization` saved, and where it differs from what
  /// was, every composite laid out again (doCompositeFixup).
  [[nodiscard]] Result<void> store_organization(std::size_t organization, const std::optional<std::pair<std::string, std::string>>& architecture);
  /// DataTypeManagerDB.updateLastChangeTime: the manager's own source archive synced now.
  [[nodiscard]] Result<void> touch_own_archive();
  void forget_prototypes();
  [[nodiscard]] Result<void> index_types();
  static void index_record(TypeIndex& index, std::string_view table, const db::Record& rec);
  /// The index after a step's record changes: its additions added; false where it has to be
  /// made again (a deletion, a record's name or key columns changed).
  [[nodiscard]] bool update_type_index(const std::vector<db::RecordChange>& changes);
  [[nodiscard]] std::int64_t type_category(const TypeSpec& type);
  /// The category at a path, made if it isn't there.
  [[nodiscard]] Result<std::int64_t> category_id(const std::vector<std::string>& path);
  /// resolve with what `make` makes for the resolver, which the outermost resolve creates first
  /// and finishes after (the queues it put off).
  [[nodiscard]] Result<std::int64_t> resolve_made(const std::function<Result<DataTypePtr>(detail::Resolver&)>& make, ConflictHandler handler);
  /// UnionDB's edits repack, telling of a new size or alignment only where there is one;
  /// StructureDB's tell of a new size always.
  [[nodiscard]] static SizeNotice union_if_changed(const DataType& c);
  /// A union's add, insert and delete move its change time only with a new length or alignment
  /// (UnionDB.repack(false, true)); a structure's edits always.
  [[nodiscard]] static bool stamps_always(const DataType& c) { return c.kind != DataType::Kind::Union; }
  /// A stored composite edited as its DB object is: a copy, `edit`, then replaceWith, its holders
  /// told as `notice` says for the composite as it stood (by default, always), its change time
  /// moved always, or as `stamps` says (false: only with a new length or alignment).
  [[nodiscard]] Result<void> edit_composite(std::int64_t id, const std::function<Result<void>(detail::Resolver&, TypeMaker&, DataType&)>& edit,
                                            const std::function<SizeNotice(const DataType&)>& notice = {},
                                            const std::function<bool(const DataType&)>& stamps = {});
  /// addParentChildRecord, or with `always` false dt.addParent: a row only for a stored child.
  [[nodiscard]] Result<void> parent_child(std::int64_t parent, std::int64_t child, bool always);
  /// dt.removeParent: one row of the pair gone.
  [[nodiscard]] Result<void> unlink_parent(std::int64_t parent, std::int64_t child);
  [[nodiscard]] Result<const program::DataTypeRecord*> stored_type(std::int64_t id, program::TypeKind kind);
  [[nodiscard]] Result<void> check_ancestry(std::int64_t composite, std::int64_t member);
  [[nodiscard]] Result<std::int64_t> component_type(const TypeSpec& type, bool is_union);
  [[nodiscard]] const compat::BuiltinType* builtin_of(const TypeSpec& type);
  [[nodiscard]] Result<void> type_size_changed(std::int64_t id, int new_length);
  /// A setting in a settings table and its names table (SettingsDBAdapterV1): the data's at an
  /// address key (Instance Settings), or a type's by its id (Default Settings).
  [[nodiscard]] Result<void> put_setting(std::string_view table, std::string_view names, std::int64_t association, std::string_view name,
                                         std::optional<std::int64_t> value);
  /// SettingsDBAdapterV1.updateSettingsRecord (a blank string none, a string's long -1) and the
  /// removal clearSetting makes: whether a record changed.
  [[nodiscard]] Result<bool> update_setting(std::string_view table, std::string_view names, std::int64_t association, std::string_view name,
                                            std::optional<std::string> text, std::int64_t number);
  [[nodiscard]] Result<bool> clear_setting(std::string_view table, std::string_view names, std::int64_t association, std::string_view name);
  /// The storage keys of the TypeDefSettingsDefinitions a typedef's base gives it: a pointer's
  /// five, an array's element's, another typedef's base's; none for the rest.
  [[nodiscard]] std::vector<std::string> typedef_setting_names(std::int64_t typedef_id);
  /// TypedefDB.updateAutoName: an auto-named typedef's name made again from its settings.
  [[nodiscard]] Result<void> update_auto_name(std::int64_t typedef_id);
  /// A type's id if the program has it, without making it.
  [[nodiscard]] std::optional<std::int64_t> existing_type_id(const TypeSpec& type);
  /// How long data of a type is at an address, and whether its length has to be kept.
  [[nodiscard]] Result<std::pair<int, bool>> data_length(program::Address at, const TypeSpec& type, std::optional<int> given);
  /// place_data's checks: the length, and the room for it.
  [[nodiscard]] Result<std::pair<int, bool>> data_room(program::Address at, const TypeSpec& type, listing::ListingModel& model,
                                                       const std::optional<std::pair<program::Address, program::Address>>& clearing, std::optional<int> given);
  /// data_room's room for `length` bytes.
  [[nodiscard]] Result<void> data_room(program::Address at, std::uint64_t length, listing::ListingModel& model,
                                       const std::optional<std::pair<program::Address, program::Address>>& clearing);
  /// What apply_data finds: the data there already, or what to clear first.
  struct DataPlan {
    bool there = false;
    std::optional<std::pair<program::Address, program::Address>> clearing;
  };
  [[nodiscard]] Result<DataPlan> plan_data(program::Address at, listing::ListingModel& model, ClearData clear,
                                           const std::function<Result<std::uint64_t>()>& measure, const std::function<std::string()>& name,
                                           const std::function<bool(std::int64_t)>& same);
  /// Listing.createData, once what's in `clearing` is cleared.
  [[nodiscard]] Result<void> place_data(program::Address at, const TypeSpec& type, listing::ListingModel& model,
                                        std::optional<std::pair<program::Address, program::Address>> clearing, std::optional<int> given);
  [[nodiscard]] bool is_void(const TypeSpec& type);
  [[nodiscard]] bool is_float(const TypeSpec& type);
  /// FunctionEditorModel.validate.
  [[nodiscard]] Result<void> check_function_edit(const FunctionEdit& edit);
  /// What the decompiler's type comes to here (findBaseType).
  [[nodiscard]] TypeSpec type_of_high(const decomp::HighType& type);
  [[nodiscard]] program::Address entry_of(std::int64_t id);
  [[nodiscard]] decomp::DecodedFunction with_sizes(const decomp::DecodedFunction& high);
  /// A symbol with what resolveStorage fills in, and how a variable that's split gets its own.
  [[nodiscard]] Result<decomp::HighSymbol> split_out(const decomp::DecodedFunction& high, const decomp::HighSymbol& symbol, int varnode);
  [[nodiscard]] decomp::HighSymbol resolved(const decomp::DecodedFunction& high, decomp::HighSymbol symbol, int representative);
  [[nodiscard]] bool needs_full_commit(std::int64_t id, const decomp::DecodedFunction& high, const decomp::HighSymbol* symbol);
  enum class ReturnCommit : std::uint8_t { None, Commit, CommitNoVoid };
  [[nodiscard]] Result<void> commit_parameters(std::int64_t id, const decomp::DecodedFunction& high, bool use_types, ReturnCommit return_commit, int source);
  [[nodiscard]] Result<void> update_high_variable(std::int64_t id, const decomp::DecodedFunction& high, decomp::HighSymbol symbol, int representative,
                                                  std::optional<std::string> name, std::optional<TypeSpec> type, int source);
  [[nodiscard]] Result<TypeSpec> check_type(const std::optional<TypeSpec>& given, bool void_ok, int default_size);
  [[nodiscard]] TypeSpec undefined_type(int size);
  [[nodiscard]] bool is_undefined(const TypeSpec& type);
  [[nodiscard]] bool is_pointer(const TypeSpec& type);
  [[nodiscard]] std::optional<TypeSpec> pointer_target(const TypeSpec& type);
  [[nodiscard]] TypeSpec indirect_type(const TypeSpec& type, const program::VariableStorage& storage);
  [[nodiscard]] Result<std::int64_t> storage_key(const program::VariableStorage& storage);
  [[nodiscard]] Result<program::VariableStorage> storage_of(const db::Record& variable);
  [[nodiscard]] detail::RangeMap scope_map();
  [[nodiscard]] Result<std::int64_t> thunk_end(std::int64_t id);
  /// FunctionUtility.getOrCreateTargetNamespace: the namespace here of the path `other` has in
  /// `symbols` (0, the global namespace, for the global one), made where there's none.
  [[nodiscard]] Result<std::int64_t> target_namespace(const program::SymbolTable& symbols, std::int64_t other);
  /// Namespace.getName(true) of a namespace here: "Global" for the global one.
  [[nodiscard]] Result<std::string> namespace_full_name(std::int64_t id);
  [[nodiscard]] Result<db::Record> function_data(std::int64_t id);
  /// VariableUtilities.findOrCreateClassStruct as the function and the types are now: the class
  /// structure of the class the function's in, or a placeholder for one; none outside a class.
  [[nodiscard]] Result<std::optional<program::VarType>> class_struct_now(std::int64_t function);
  [[nodiscard]] Result<std::unique_ptr<FunctionVariables>> variables_of(std::int64_t id);
  [[nodiscard]] Result<Ranges> body_of(std::int64_t id);
  [[nodiscard]] int ordinal_of(const db::Record& param) const;
  [[nodiscard]] Result<void> renumber_parameters(FunctionVariables& variables);
  [[nodiscard]] Result<void> set_storage_and_type(db::Record& variable, const program::VariableStorage& storage, const TypeSpec& type);
  [[nodiscard]] Result<db::Record> new_variable(std::string_view name, std::int64_t function, int type, int offset, const program::VariableStorage& storage, int source);
  [[nodiscard]] std::string variable_name(const db::Record& variable, const program::VariableStorage& storage);
  [[nodiscard]] Result<std::vector<db::Record>> symbols_in_function(std::int64_t function, std::string_view name);
  [[nodiscard]] bool is_parameter_offset(const db::Record& data, std::int64_t offset);
  [[nodiscard]] Result<void> check_variable_name(std::int64_t parent, std::string_view name, std::int64_t except);
  [[nodiscard]] Result<void> check_high_name(std::int64_t id, std::int64_t end, std::string_view name);
  [[nodiscard]] Result<program::VariableStorage> resize_storage(const program::VariableStorage& current, const TypeSpec& type, bool align, std::int64_t function);
  [[nodiscard]] Result<program::VariableStorage> check_storage(program::VariableStorage storage, const TypeSpec& type, bool force, std::int64_t function);
  [[nodiscard]] Result<void> check_conflict(const FunctionVariables& variables, std::int64_t self, int first_use, const program::VariableStorage& storage, bool remove);
  [[nodiscard]] const program::CallingConventions* conventions();
  [[nodiscard]] const program::PrototypeModel* convention_of(const db::Record& data);
  /// ApplyFunctionSignatureCmd.updateStackPurgeSize: a purge from the convention, or from where
  /// its parameters went, unless the function has a valid one.
  [[nodiscard]] Result<void> update_stack_purge(std::int64_t id);
  /// ApplyFunctionSignatureCmd.setName (RENAME_IF_DEFAULT): the InvalidInputException's message
  /// where it fails.
  [[nodiscard]] Result<std::optional<std::string>> signature_rename(std::int64_t id, std::string_view name, int source);
  /// ApplyFunctionSignatureCmd.getCallingConvention: the one asked for if the compiler spec has it,
  /// else the function's own.
  [[nodiscard]] Result<std::optional<std::string>> signature_convention(std::int64_t id, std::string_view wanted, bool preserve = false);
  [[nodiscard]] Result<std::string> convention_name(const db::Record& data);
  /// getCallingConventionID: `restrictive`, a name neither the compiler spec nor the program
  /// knows, nor a generic one, is refused.
  [[nodiscard]] Result<int> convention_id(std::string_view name, bool restrictive = true);
  [[nodiscard]] Result<void> paint_body(std::int64_t id, const Ranges& body);
  [[nodiscard]] Result<void> remove_variable_references(std::int64_t function, const Ranges& body);
  [[nodiscard]] Result<void> release_variable_references(std::int64_t function, std::int64_t from_key);
  [[nodiscard]] Result<bool> delete_function(std::int64_t id);
  [[nodiscard]] Result<void> set_function_flag(std::int64_t id, int flag, bool on);
  [[nodiscard]] Result<void> note_signature_source(std::int64_t id, int source, const TypeSpec& type);
  [[nodiscard]] Result<TypeSpec> type_of(const db::Record& variable);
  [[nodiscard]] Result<DynamicLayout> dynamic_layout(std::int64_t id, const db::Record& data);
  [[nodiscard]] const compat::BuiltinType* void_builtin() const;
  [[nodiscard]] Result<void> clear_function_tags(std::int64_t id);
  [[nodiscard]] bool is_defined_data(program::Address address);
  [[nodiscard]] bool is_reserved_name(std::string_view name) const;
  [[nodiscard]] Result<bool> after_undo_or_redo(Result<bool> r);
  /// SymbolDB.checkEditOK: a label named for the register at its address stays that way.
  [[nodiscard]] Result<void> check_register_label(const db::Record& record);
  struct RefList;
  [[nodiscard]] Result<std::unique_ptr<RefList>> read_refs(bool from, std::int64_t key);
  [[nodiscard]] Result<void> write_refs(RefList& list);
  [[nodiscard]] Result<void> write_ref_rows(RefList& list, const std::vector<std::int64_t>& gone);
  [[nodiscard]] Result<void> save_refs(RefList& list, const std::vector<std::int64_t>& gone);
  [[nodiscard]] Result<void> make_room_for_ref(RefList& list);
  [[nodiscard]] Result<std::int64_t> reference_key(program::Address address);
  [[nodiscard]] Result<void> add_ref(program::Address from, program::Address to, int type, int source, int op, bool is_offset, bool is_shift, std::int64_t extra);
  [[nodiscard]] Result<void> remove_ref(std::int64_t from_key, std::int64_t to_key, int op, bool tell_instruction = true);
  [[nodiscard]] Result<void> remove_refs_from_op(std::int64_t from_key, int op, bool only_non_memory);
  /// A reference kept across a change that drops it, to be put back.
  struct KeptReference {
    program::Address to;
    int type = 0;
    int source = 0;
  };
  /// DataUtilities.getExternalPointerReference: the external reference from operand 0, if any.
  [[nodiscard]] Result<std::optional<KeptReference>> external_reference_from(program::Address from);
  /// restoreReference: ReferenceManager.addExternalReference(from, 0, its location, source, type),
  /// which takes the operand's other references away.
  [[nodiscard]] Result<void> restore_external_reference(program::Address from, const KeptReference& ref);
  [[nodiscard]] Result<void> set_ref_symbol(std::int64_t from_key, std::int64_t to_key, int op, std::int64_t symbol);
  [[nodiscard]] Result<void> release_references(const db::Record& label);
  [[nodiscard]] int ref_level(int type) const;
  [[nodiscard]] int combine_ref_types(int fresh, int old) const;
  /// The function whose body holds an address, from the SCOPE ADDRESSES ranges.
  [[nodiscard]] Result<std::optional<std::int64_t>> function_holding(program::Address address);
  /// getFunctionsOverlapping: the functions whose bodies hold any of `set`, by address, as this
  /// step has them (the SCOPE ADDRESSES ranges, where a model is behind).
  [[nodiscard]] Result<std::vector<std::int64_t>> functions_holding(const program::AddressSet& set);

  [[nodiscard]] Result<std::int64_t> address_key(program::Address address);
  [[nodiscard]] Result<std::vector<db::Record>> symbols_at(std::int64_t key);
  [[nodiscard]] Result<db::Record> symbol(std::int64_t id);
  [[nodiscard]] Result<void> write_symbol(db::Record& record);
  [[nodiscard]] Result<db::Record> new_symbol(std::string_view name, std::int64_t parent, std::int64_t address_key, int type, bool primary, int source);
  [[nodiscard]] Result<void> add_label_history(std::int64_t key, int action, std::string_view text);
  [[nodiscard]] std::string symbol_name(const db::Record& record);
  [[nodiscard]] int source_of(const db::Record& record) const;
  [[nodiscard]] std::int64_t parent_of(const db::Record& record);
  [[nodiscard]] bool is_primary(const db::Record& record) const;
  [[nodiscard]] Result<void> check_name(std::string_view name) const;
  /// Whether the writer may replace something of this source, noting either way.
  [[nodiscard]] bool may_replace(int source, std::string_view kind, program::Address address, std::string_view before, std::string_view after);
  [[nodiscard]] Result<void> set_name_and_parent(db::Record record, std::string_view name, std::int64_t parent, int source, bool check_duplicates);
  [[nodiscard]] Result<bool> make_primary(db::Record record);
  [[nodiscard]] Result<bool> delete_symbol(const db::Record& record);
  [[nodiscard]] Result<bool> in_function(std::int64_t parent);
  [[nodiscard]] Result<bool> descends_from(std::int64_t parent, std::int64_t id);
  /// Namespace.isExternal of a namespace here: a library, what's in one, an external function.
  [[nodiscard]] Result<bool> namespace_external(std::int64_t id);
  /// SymbolType.isValidParent: whether the symbol may move into `parent`.
  [[nodiscard]] Result<bool> valid_parent(const db::Record& record, std::int64_t parent);
  [[nodiscard]] Result<int> bookmark_type_id(std::string_view type, bool create);

  program::Program* program_ = nullptr;
  const compat::Profile* profile_ = nullptr;
  std::int64_t manager_id_ = 0;  ///< the database's id
  std::string archive_name_;     ///< an archive's name
  ArchiveKind archive_kind_ = ArchiveKind::File;
  bool prototypes_loaded_ = false;
  const OverwriteRow* writer_row_ = nullptr;
  std::string writer_name_;
  std::vector<Overwritten> overwritten_;
  std::unordered_map<std::string, int> prototype_ids_;
  std::set<std::int64_t> prototypes_added_;  ///< by the step that's running
  std::map<int, bool> prototype_unimplemented_;  ///< which of them have no p-code
  std::filesystem::path item_dir_;
  std::unique_ptr<db::Writer> writer_;
  std::function<Result<std::optional<std::int64_t>>(std::string_view)> type_fallback_;
  std::uint64_t commits_ = 0;
  int user_source_ = 0;
  int default_source_ = 0;
  int ai_source_ = 0;
  int analysis_source_ = 0;
  std::optional<program::DataTypeManager> types_;
  std::optional<std::string> group_;  ///< group_steps' name
  bool group_committed_ = false;
  std::optional<TypeIndex> type_index_;
  std::map<std::int64_t, NewType> new_types_;  ///< made since the types were last read
  std::unique_ptr<detail::Resolver> resolver_;  ///< the outermost resolve's, while it runs
  bool keep_deleted_ = false;
  std::map<std::int64_t, DataTypePtr> deleted_types_;  ///< keep_deleted_types: each as it was
  /// DataTypeManagerDB's IdsToDataTypeMap: a type found by its source archive (0 local) and
  /// universal id, kept until it's deleted or undo empties the cache, even when an update has
  /// given the type another source or id since (as Java's keeps it).
  std::map<std::pair<std::int64_t, std::int64_t>, std::int64_t> ids_to_types_;
  /// step's commit: the writer's, then undo's bookkeeping and a refresh.
  [[nodiscard]] Result<void> commit_step(std::string name, bool merge, std::map<std::pair<std::int64_t, std::int64_t>, std::int64_t> ids_before);
  /// The cache as it was before each step undo could take back, nearest last, and as it was
  /// after each step redo would bring back: undo gives what a run without the step would have.
  std::vector<std::map<std::pair<std::int64_t, std::int64_t>, std::int64_t>> ids_before_steps_, ids_after_undone_;
  std::unique_ptr<program::CallingConventions> conventions_;
  int imported_source_ = 0;
  int parameter_type_ = 6, local_type_ = 7;
  bool clearing_fall_throughs_ = false;
  std::optional<std::pair<program::Address, program::Address>> thunk_hint_;
  /// The compiler spec's injects, each set compiled in one model's disassembler and good for that
  /// one alone: by the disassembler's number, for the last few models. None for one that failed.
  struct Injects {
    std::uint64_t sleigh = 0;
    std::optional<decomp::InjectLibrary> library;
  };
  std::vector<Injects> injects_;
  listing::ListingModel* flow_model_ = nullptr;
  /// What the step under way has written and cleared, which the program and the model don't show
  /// until it ends: its disassembly reads the bytes and doesn't see the code.
  program::PendingBytes written_;
  std::vector<std::pair<program::Address, program::Address>> cleared_;
  std::optional<program::Address> effective_image_base_;
  int ref_fall_through_ = 0;
  /// FunctionManagerDB.functionChanged: its thunks are told too.
  void function_changed(std::int64_t id, bool signature);
  std::vector<FunctionChange>* function_changes_ = nullptr;
  int ref_external_ = 0, ref_indirection_ = 0, ref_data_ = 0, ref_data_ind_ = 0, ref_read_ = 0, ref_write_ = 0;
  int ref_read_write_ = 0, ref_read_ind_ = 0, ref_write_ind_ = 0, ref_read_write_ind_ = 0;
  std::vector<int> ref_calls_;
  int label_type_ = 0;
  int function_type_ = 0;
  int namespace_type_ = 0;
  int class_type_ = 0;
  int library_type_ = 0;
};

/// DataTypeSyncState.
enum class SyncState : std::uint8_t { Unknown, InSync, Update, Commit, Conflict, Orphan };
/// A source archive's own types by universal id, to ask how a client's types stand with it.
class SyncIndex {
 public:
  explicit SyncIndex(const program::DataTypeManager& source);
  [[nodiscard]] const program::DataTypeManager& source() const { return *source_; }
  /// sourceDTM.getDataType(sourceDTM.getLocalSourceArchive(), its universal id), of its kind.
  [[nodiscard]] const program::DataTypeRecord* type_of(const program::DataTypeRecord& client_type) const;

 private:
  const program::DataTypeManager* source_;
  std::unordered_map<std::int64_t, const program::DataTypeRecord*> by_uid_;
};
/// DataTypeSyncInfo.computeSyncState of a client's type taken from an archive (none: not open).
[[nodiscard]] SyncState sync_state(const program::DataTypeRecord& ref, const SyncIndex* source);
/// DataTypeSyncInfo.computeSyncState of a type of `client` taken from `source` (none: not open).
[[nodiscard]] SyncState sync_state(const program::DataTypeManager& client, std::int64_t id, const program::DataTypeManager* source);
/// DataTypeSynchronizer.getSyncStatus, the tree's: Unknown for a type of the client's own; where
/// its archive isn't open, Commit if it changed since it was synced, else InSync.
[[nodiscard]] SyncState tree_sync_state(const program::DataTypeManager& client, const program::DataTypeRecord& ref, const SyncIndex* source);
/// DataTypeManager.getDataTypes(sourceArchive): the client's types taken from the archive with
/// that universal id, by path.
[[nodiscard]] std::vector<std::int64_t> associated_types(const program::DataTypeManager& client, std::int64_t archive_id);
/// The source archive's own type a client's type is of (by its universal id), if it has it.
[[nodiscard]] std::optional<std::int64_t> source_type_of(const program::DataTypeManager& client, std::int64_t id, const program::DataTypeManager& source);
/// DataTypeSyncInfo.canUpdate and canCommit.
[[nodiscard]] bool can_update(SyncState state);
[[nodiscard]] bool can_commit(SyncState state);

}  // namespace geryon::edit
