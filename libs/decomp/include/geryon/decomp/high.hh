#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"
#include "geryon/program/functions.hh"

namespace geryon::decomp {

/// A varnode of the decompiler's syntax tree, with its flags (Varnode.decode). `space` is none
/// for what isn't an address of the program: a join's pieces, a call's specification.
struct HighVarnode {
  const program::AddressSpace* space = nullptr;
  std::uint64_t offset = 0;
  int size = 0;
  std::optional<program::VariableStorage> join;  ///< the pieces, for a varnode in the join space
  bool input = false, persists = false, addr_tied = false, unaffected = false, is_volatile = false;
  int group = -1;  ///< its merge group
  int def = -1;    ///< the op writing it, by index
  std::vector<int> reads;  ///< ops reading it, by index
  int high = -1;   ///< its variable, by index
  int ref = -1;    ///< the decompiler's reference to it (VarnodeAST.getUniqueId), or -1
  /// VarnodeAST.getUniqueId as Java's factory numbers it: the ref, or for a special input (which
  /// has none) the next id after every one seen so far, in the order they're decoded.
  int unique = -1;
  /// A LOAD's or STORE's <spaceid> (the space's id) or an INDIRECT's <iop> (the op's reference):
  /// Java decodes it as a constant of that value (Varnode.decode). Its space stays null here.
  std::optional<std::uint64_t> special;
};

/// A high p-code op (PcodeOpAST).
struct HighOp {
  program::Address address;
  std::uint32_t uniq = 0;  ///< SequenceNumber.getTime, what tokens refer to it by
  int code = 0;            ///< its opcode's number
  int block = -1;
  int order = 0;           ///< its place in its block
  int output = -1;         ///< by index
  std::vector<int> inputs;
};

/// A basic block (PcodeBlockBasic): what it covers, its edges and its ops in order.
struct HighBlock {
  std::vector<std::pair<program::Address, program::Address>> cover;
  std::vector<int> in, out;
  std::vector<int> ops;
};

struct HighType;

/// A high variable (HighVariable): the varnodes that are one variable.
struct HighVariable {
  enum class Kind { Other, Global, Local, Param, Constant };
  Kind kind = Kind::Other;
  std::uint64_t symbol = 0;  ///< its symbol's id, if any
  int offset = -1;           ///< where it starts in the symbol, if it's part of one
  int representative = -1;   ///< by index
  std::vector<int> instances;
  /// HighVariable.getDataType: its <high>'s type (FillOutStructureHelper's fields take it).
  std::shared_ptr<const HighType> type;
};

/// A data type as the decompiler gives it (PcodeDataTypeManager.decodeDataType).
struct HighType {
  enum class Kind { Void, Base, Pointer, Array };
  Kind kind = Kind::Base;
  std::string name;
  std::uint64_t id = 0;  ///< Base: the program's id, or a built-in's in the decompiler's numbering
  int size = 0;          ///< Pointer: its length. Base with no name: what the decompiler made up
  int count = 0;         ///< Array: its elements
  std::shared_ptr<const HighType> target;
  /// A partial union (TypePartialUnion, Java's PartialUnion), still Base: the union it's part of,
  /// and where it starts there.
  std::shared_ptr<const HighType> container;
  int container_offset = 0;
};

/// A symbol of the function's scope (HighSymbol and its first SymbolEntry).
struct HighSymbol {
  std::uint64_t id = 0;
  std::string name;
  HighType type;
  bool type_lock = false, name_lock = false, is_this = false, is_hidden = false;
  int category = -1;  ///< 0: a parameter; 1: an equate
  int index = -1;     ///< a parameter's slot
  int size = 0;
  program::VariableStorage storage;      ///< where it's mapped: a dynamic one holds its hash
  std::optional<std::uint64_t> hash;     ///< a dynamic entry's
  std::optional<program::Address> first_use;
  int variable = -1;  ///< its high variable, by index
  int order = 0;      ///< its place in the scope, equates and all

  [[nodiscard]] bool is_parameter() const { return category == 0; }
};

/// HighFunction's scope and prototype: what's needed to write them back.
struct HighLocals {
  std::string convention;
  bool varargs = false;
  HighType return_type;
  program::VariableStorage return_storage;
  std::vector<HighSymbol> symbols;
  std::vector<HighSymbol> equates;  ///< EquateSymbols: no variable, but Commit Locals writes them as if so  ///< by id
  std::vector<int> params;          ///< by slot, as indexes of `symbols`

  int mapped = 0;                   ///< symbols in the scope, equates and all

  [[nodiscard]] const HighSymbol* find(std::uint64_t id) const;
  /// LocalSymbolMap.getSymbols: a Java HashMap's order, which decides what's done last when two
  /// symbols write the same thing.
  [[nodiscard]] std::vector<const HighSymbol*> in_map_order() const;
};

/// HighFunction's syntax tree (PcodeSyntaxTree and its highlist).
struct HighTree {
  std::vector<HighVarnode> varnodes;
  std::vector<HighOp> ops;
  std::vector<HighBlock> blocks;
  std::vector<HighVariable> variables;
  std::unordered_map<int, int> varnode_by_ref;
  std::unordered_map<std::uint32_t, int> op_by_uniq;

  /// The op a token refers to, by index, or -1.
  [[nodiscard]] int op(std::uint32_t uniq) const;
  [[nodiscard]] int varnode(int ref) const;
};

/// Reads <ast> or <highlist>, whichever `in` is at, into `tree`.
[[nodiscard]] Result<void> decode_tree(const Ids& ids, const program::AddressFactory& spaces, Decoder& in, HighTree& tree);
/// Reads <localdb> into `locals`.
[[nodiscard]] Result<void> decode_locals(const Ids& ids, const program::AddressFactory& spaces, Decoder& in, HighLocals& locals);
/// Reads <prototype>'s attributes into `locals`.
[[nodiscard]] Result<void> decode_prototype(const Ids& ids, const program::AddressFactory& spaces, Decoder& in, HighLocals& locals);
/// HighSymbol.getHighVariable: the first of its largest variables, by index, or -1.
[[nodiscard]] int symbol_variable(const HighTree& tree, std::uint64_t symbol);
/// Where a global variable's symbol starts in memory: its first memory instance, less where the
/// variable starts in the symbol (a use's own varnode may be a register it was read into); none
/// for one with no instance in memory.
[[nodiscard]] std::optional<program::Address> global_address(const HighTree& tree, const HighVariable& v);
/// GlobalSymbolMap's symbol whose storage starts at `at`: the first global variable there, by
/// index, or -1.
[[nodiscard]] int global_variable_at(const HighTree& tree, program::Address at);
/// HighVariable.requiresDynamicStorage, of a variable with this representative.
[[nodiscard]] bool requires_dynamic_storage(const HighTree& tree, int representative);

/// new DynamicHash(varnode, tree): what finds a variable again whose storage says nothing, and
/// the address it hangs on. The hash is 0 if there's no good one.
struct DynamicHash {
  std::uint64_t hash = 0;
  std::optional<program::Address> address;
};
[[nodiscard]] DynamicHash dynamic_hash(const HighTree& tree, int varnode);
/// new DynamicHash(op, slot, tree): what finds an op's input in `slot`, or its output for -1, again
/// (Force Union Field's facet). The hash is 0 if there's no good one.
[[nodiscard]] DynamicHash op_hash(const HighTree& tree, int op, int slot);
/// new DynamicHash(varnode, 0): what finds a constant again.
[[nodiscard]] DynamicHash constant_hash(const HighTree& tree, int varnode);
/// DynamicHash.calcConstantHash when there's one copy of `value` in the instruction `ops`, else 0.
[[nodiscard]] std::uint64_t single_constant_hash(const std::vector<lang::PcodeOpData>& ops, program::Address at, std::int64_t value);

}  // namespace geryon::decomp
