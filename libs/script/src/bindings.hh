#pragma once

// What the `_geryon` module's parts share: the handle types behind the API's objects, and the
// conversions every part needs. Only CPython's limited API is used in the module's sources, so
// they also build as a stable-ABI extension for the wheel.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nanobind/nanobind.h>

#include "geryon/graph/attributed.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "view.hh"

namespace geryon::decomp {
struct DecodedFunction;
}

namespace geryon::script::detail {

namespace nb = nanobind;

using ViewPtr = std::shared_ptr<ProgramView>;

struct PyAddress {
  ViewPtr view;
  program::Address address;
};
struct PyAddressRange {
  ViewPtr view;
  program::Address first, last;
};
struct PyAddressSet {
  ViewPtr view;
  program::AddressSet set;
};
struct PyProject {
  std::shared_ptr<ProjectHandle> handle;
};
struct PyProgramSet {
  std::shared_ptr<ProjectHandle> handle;
};
struct PyProgram {
  ViewPtr view;
};
/// What p.analyze() gives.
struct PyAnalysis {
  Analyzed analyzed;
};
struct PyMemory {
  ViewPtr view;
};
/// p.search: the Search panel's modes.
struct PySearchApi {
  ViewPtr view;
};
/// p.jni: the program's JNI side.
struct PyJni {
  ViewPtr view;
};
struct PyBlock {
  ViewPtr view;
  std::int64_t id = 0;
};
struct PyFunction {
  ViewPtr view;
  std::int64_t id = 0;  ///< its symbol's
};
struct PyFunctionSet {
  ViewPtr view;
};
struct PyFunctionTag {
  ViewPtr view;
  std::string name;
};
struct PyFunctionTagSet {
  ViewPtr view;
};
struct PySymbol {
  ViewPtr view;
  std::int64_t id = 0;
};
struct PySymbolSet {
  ViewPtr view;
};
struct PyNamespaceSet {
  ViewPtr view;
};
/// A library the program names (a symbol of that type), and what it takes from one: an external
/// location, the symbol at an EXTERNAL address.
struct PyLibrary {
  ViewPtr view;
  std::int64_t id = 0;
};
struct PyExternal {
  ViewPtr view;
  std::int64_t id = 0;
};
struct PyExternalSet {
  ViewPtr view;
};
/// A program's trees, its stored options and its source files: p.trees, p.options, p.source_files.
struct PyTreeSet {
  ViewPtr view;
};
struct PyOptionSet {
  ViewPtr view;
};
struct PySourceFileSet {
  ViewPtr view;
};
/// A data type, by its id in the program's data type manager.
struct PyDataType {
  ViewPtr view;
  std::int64_t id = 0;
};
struct PyTypeSet {
  ViewPtr view;
};
/// A register, by its place among the language's.
struct PyRegister {
  ViewPtr view;
  int index = -1;
};
struct PyRegisterSet {
  ViewPtr view;
};
/// An equate, found again by its name at each use.
struct PyEquate {
  ViewPtr view;
  std::string name;
};
struct PyEquateSet {
  ViewPtr view;
};
struct PyColorSet {
  ViewPtr view;
};
struct PyPropertyMap {
  ViewPtr view;
  std::string name;
};
struct PyPropertySet {
  ViewPtr view;
};

struct PyInstruction {
  ViewPtr view;
  program::Address address;
};
/// A basic block: a run of instructions entered at the top and left at the bottom.
struct PyBasicBlock {
  ViewPtr view;
  program::Address first, last;
};
struct PyInstructionSet {
  ViewPtr view;
};
/// An operand of an instruction, as it was when read.
struct PyOperand {
  ViewPtr view;
  int index = 0;
  std::string text;
  std::optional<std::string> reg;
  std::optional<std::int64_t> value;
  std::optional<program::Address> address;
  program::Address at;  ///< its instruction's
};
struct PyData {
  ViewPtr view;
  program::Address address;
};
struct PyDataSet {
  ViewPtr view;
};
/// A reference, as it was when read: references have no identity to look up again.
struct PyReference {
  ViewPtr view;
  program::Address from, to;
  int type = 0;
  int op = -1;
  int source = 0;
  bool primary = false;
};
struct PyReferenceSet {
  ViewPtr view;
};
struct PyComment {
  ViewPtr view;
  program::Address address;
  int kind = 0;  ///< CommentType: EOL, PRE, POST, PLATE, REPEATABLE
  std::string text;
};
struct PyCommentSet {
  ViewPtr view;
};
struct PyBookmark {
  ViewPtr view;
  program::Address address;
  std::string type, category, comment;
};
struct PyBookmarkSet {
  ViewPtr view;
};

/// A raw p-code varnode and op, as they were when read.
struct PyVarnode {
  ViewPtr view;
  std::string space;
  std::uint64_t offset = 0;
  int size = 0;
};
struct PyPcodeOp {
  ViewPtr view;
  program::Address address;
  std::string opcode;
  std::optional<PyVarnode> output;
  std::vector<PyVarnode> inputs;
  std::string text;
};

/// Walks the instructions or the defined data of some ranges (all of memory, for none) in
/// address order, finding its place again at each step, so what changes meanwhile doesn't upset
/// it.
template <class Handle>
struct AddressIterator {
  ViewPtr view;
  std::vector<std::pair<program::Address, program::Address>> ranges;
  std::size_t range = 0;
  std::optional<program::Address> last;  ///< what it gave last
  std::string mnemonic;                  ///< instructions: only this one, in upper case
  bool strings = false;                  ///< data: only what has a string's value
};

/// Walks handles made from ids taken when the walk began, so what changes meanwhile doesn't
/// upset it.
template <class Handle>
struct IdIterator {
  ViewPtr view;
  std::vector<std::int64_t> ids;
  std::size_t next = 0;
};

template <class Handle>
void bind_id_iterator(nb::module_& m, const char* name) {
  nb::class_<IdIterator<Handle>>(m, name)
      .def("__iter__", [](nb::handle self) { return nb::borrow(self); })
      .def("__next__", [](IdIterator<Handle>& it) {
        if (it.next >= it.ids.size()) throw nb::stop_iteration();
        return Handle{it.view, it.ids[it.next++]};
      });
}

/// An address-like value as an address of the program: an Address, an int (an offset in the default
/// space), text naming a symbol or an address, with "+n" or "-n" after it if wanted, or anything
/// with an `address` of its own. Raises for what names nothing.
[[nodiscard]] program::Address to_address(const ViewPtr& view, nb::handle value);
/// An address as Ghidra shows it.
[[nodiscard]] std::string address_text(const program::Address& address);
[[nodiscard]] PyAddressSet make_set(const ViewPtr& view, const std::vector<std::pair<program::Address, program::Address>>& ranges);

/// What a where() takes for a name: a glob (`*` any run, `?` any one character), or a
/// compiled `re` pattern, which is searched for. None takes everything.
class TextFilter {
 public:
  TextFilter() = default;
  /// `keyword` is what the caller called it, for the message when it is neither.
  TextFilter(nb::handle value, const char* keyword);
  /// Text that must be the whole of what is matched.
  static TextFilter exactly(std::string text);
  [[nodiscard]] bool all() const { return !glob_ && !exact_ && pattern_ == nullptr; }
  [[nodiscard]] bool operator()(const std::string& text) const;

 private:
  std::optional<std::string> glob_, exact_;
  PyObject* pattern_ = nullptr;  ///< the caller's pattern, which outlives the call this filters for
};
/// What a where() or a search takes for `within`: an AddressSet, an AddressRange, a
/// MemoryBlock, a Function for its body, or a pair of addresses, first and last. Nothing for None.
[[nodiscard]] std::optional<program::AddressSet> addresses_within(const ViewPtr& view, nb::handle value);
/// A memory block's first and last address.
[[nodiscard]] std::pair<program::Address, program::Address> block_range(const PyBlock& block);
/// A source of names as Symbol.source gives it ("USER_DEFINED" …), from that or from "user",
/// "analysis", "imported", "ai", "default", in any case.
[[nodiscard]] std::string source_name_of(const std::string& name);

/// Writing: every write is a ChangeSet item. `fields` are the op's, as the op table has
/// them (docs/reference/changeset.md); what the item made comes back.
changeset::Value write(const ViewPtr& view, std::string op, changeset::Value::Object fields);
/// A ChangeSet value as Python has it: None, a bool, int, float, str, bytes, list or dict.
[[nodiscard]] nb::object to_python(const changeset::Value& value);
/// An address as an item's field: "space:hex".
[[nodiscard]] changeset::Value address_field(const program::Address& address);
[[nodiscard]] inline changeset::Value text_field(std::string text) { return changeset::Value::text(std::move(text)); }
/// Who a name or a reference is from, as an item's `source`: "user", "analysis", "imported",
/// "ai" or "default", from those or from Ghidra's own names ("USER_DEFINED" …) in any case.
[[nodiscard]] changeset::Value source_field(const std::string& name);
/// A namespace given as its full name, a namespace's Symbol, or None for the global one.
[[nodiscard]] std::string namespace_path(const ViewPtr& view, nb::handle value);
/// p.transaction(name) and p.dry_run(label): what `with` takes.
[[nodiscard]] nb::object make_transaction(const ViewPtr& view, std::optional<std::string> name);
[[nodiscard]] nb::object make_dry_run(const ViewPtr& view, std::optional<std::string> label);
/// A ChangeSet made elsewhere (p.search.replace()), to look at, keep or apply.
[[nodiscard]] nb::object make_changeset(const ViewPtr& view, changeset::ChangeSet changes);
/// Sets or clears (with none) the comment of a kind at an address.
void write_comment(const ViewPtr& view, const program::Address& address, int kind, const std::optional<std::string>& text);

/// The comment of a kind (CommentType's ordinal) at an address.
[[nodiscard]] std::optional<std::string> comment_at(const ViewPtr& view, const program::Address& address, int kind);
/// A comment kind by its name in any case: "eol", "pre", "post", "plate", "repeatable".
[[nodiscard]] int comment_kind(const std::string& name);

/// The references to exactly an address, in the order they were added; and from one, by operand.
[[nodiscard]] std::vector<PyReference> references_to(const ViewPtr& view, const program::Address& address);
[[nodiscard]] std::vector<PyReference> references_from(const ViewPtr& view, const program::Address& address);
/// The references from the code units starting in some ranges, in address order.
[[nodiscard]] std::vector<PyReference> references_from(const ViewPtr& view, const std::vector<std::pair<program::Address, program::Address>>& ranges);
/// Whether a reference type's name is a call's.
[[nodiscard]] bool is_call_type(const ViewPtr& view, int type);
/// A data type as an op takes it: as it is written, or one of p.types, by its path.
[[nodiscard]] std::string type_text(nb::handle type);
/// The data type of an id, if the program stores one of it.
[[nodiscard]] std::optional<PyDataType> data_type_of(const ViewPtr& view, std::int64_t id);
/// The name of the equate on an operand of the code unit at an address, if it has one.
[[nodiscard]] std::optional<std::string> equate_at(const ViewPtr& view, const program::Address& address, int operand);
/// The value a register is taken to have at an address, as an int, or None.
[[nodiscard]] nb::object register_value_at(const ViewPtr& view, const std::string& name, const program::Address& address);

/// What a function's API has of the other parts.
[[nodiscard]] std::vector<PyReference> function_call_sites(const PyFunction& function);
[[nodiscard]] std::vector<PyFunction> function_callers(const PyFunction& function);
[[nodiscard]] std::vector<PyFunction> function_callees(const PyFunction& function);
[[nodiscard]] AddressIterator<PyInstruction> function_instructions(const PyFunction& function);
/// An instruction's raw p-code, one of three ways.
enum class PcodeVariant { Sleigh, Overrides, Decompiler };
/// A function's basic blocks, by address: BasicBlockModel's, over its body.
[[nodiscard]] std::vector<PyBasicBlock> function_blocks(const PyFunction& function);
/// A function's raw p-code, every instruction's in address order, as "sleigh", "overrides" or "decompiler" has it.
[[nodiscard]] std::vector<PyPcodeOp> function_pcode(const PyFunction& function, const std::string& variant);
/// A raw p-code variant by its name.
[[nodiscard]] PcodeVariant pcode_variant_named(const std::string& name);
[[nodiscard]] std::vector<PyData> function_strings(const PyFunction& function);
/// Decompiles a function and waits for it; gy.DecompileError where the decompiler fails.
/// The decompile calls take the same keywords: options, rules and groups by name, for
/// that call alone; None for each that isn't given. A style is high p-code's to ask for: the
/// decompiler writes C under "decompile" alone.
[[nodiscard]] nb::object function_decompile(const PyFunction& function, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout);
/// A function decompiled as decompile() makes it, its result as decoded: what a function comparison
/// reads. Raises DecompileError as decompile() does.
[[nodiscard]] std::shared_ptr<const decomp::DecodedFunction> decoded_function(const PyFunction& function);
/// Triage the Changes for Matches.triage(): each pair through compare_triage on `profile`
/// (ai.batch.profile where empty), one at a time, kept as a batch in a's project where it's in
/// one; a pair whose ask fails has its error. Stops at the budget (tokens, dollars; 0 for none).
struct TriageResult {
  program::Address a, b;
  bool failed = false;
  std::string error, kind, line;
  int interest = 0;
  double confidence = 0;
};
[[nodiscard]] std::vector<TriageResult> triage_pairs(const PyProgram& a, const PyProgram& b, const std::vector<std::pair<program::Address, program::Address>>& pairs,
                                                     const std::string& profile, std::int64_t max_tokens, double max_cost);
/// fn.compare(other): a FunctionComparison.
[[nodiscard]] nb::object function_compare(const PyFunction& a, const PyFunction& b, bool ignore_bytes, bool ignore_constants, bool ignore_registers, bool structural,
                                          int fold_min_blocks);
/// A function's high p-code under a simplification style: gy.Function.high_pcode.
[[nodiscard]] nb::object function_high_pcode(const PyFunction& function, nb::handle style, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout);
/// A program's functions decompiled, as they finish: gy.Program.decompile_many.
[[nodiscard]] nb::object decompile_many(const ViewPtr& view, nb::handle functions, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout);
/// An instruction's raw p-code: with the listing's overrides, or as Sleigh alone gives it.
[[nodiscard]] std::vector<PyPcodeOp> instruction_pcode(const ViewPtr& view, const program::Address& address, PcodeVariant variant);

/// A graph made natively as a gy.graph.Graph: a p-code graph, `focus` the vertex Ghidra's
/// task focuses, `label_attribute` what its vertices show, `program` the program's path.
[[nodiscard]] nb::object native_graph(graph::AttributedGraph g, std::optional<graph::Vertex> focus, std::string label_attribute, const std::string& program);
/// Graphs of a program, as gy.graph.Graph objects. A function's control flow as Ghidra's Function
/// Graph has it: fn.cfg().
[[nodiscard]] nb::object function_cfg(const PyFunction& function);
/// The calls around a function, as the call graph explorer draws them: fn.call_graph().
/// `callers` and `callees` are the depths each way, `depth` where one isn't given; the filters are
/// analysis::calls::Filter's.
[[nodiscard]] nb::object function_call_graph(const PyFunction& function, int depth, std::optional<int> callers, std::optional<int> callees, int per_vertex, bool fold_thunks,
                                             bool externals, bool computed, bool tail_jumps, bool address_taken, bool group_externals, bool data);
/// Every call in the program, a vertex per function: p.call_graph(). `isolated` keeps the
/// functions that call nothing and that nothing calls.
[[nodiscard]] nb::object program_call_graph(const ViewPtr& view, bool fold_thunks, bool externals, bool computed, bool tail_jumps, bool address_taken, bool isolated);
/// A Graph menu graph, by its kind ("block_flow", "code_flow", "calls", "data_references",
/// "data_references_to", "data_references_from"): p.graph().
[[nodiscard]] nb::object program_graph(const ViewPtr& view, const std::string& kind, const std::optional<std::string>& model, nb::handle selection, nb::handle location,
                                       int max_code_lines, bool entry_point_nexus, int max_reference_depth);

/// The module imported outside an application (the wheel's): the user's settings, and what is
/// done when Python stops.
void standalone_setup();

void bind_writes(nb::module_& m);
void bind_address(nb::module_& m);
void bind_notes(nb::module_& m);
void bind_references(nb::module_& m);
void bind_code(nb::module_& m);
void bind_decompile(nb::module_& m);
void bind_functions(nb::module_& m);
void bind_symbols(nb::module_& m);
void bind_externals(nb::module_& m);
void bind_marks(nb::module_& m);
void bind_types(nb::module_& m);
void bind_layout(nb::module_& m);
void bind_search(nb::module_& m);
void bind_patches(nb::module_& m);
/// p.patch, p.patches and p.find_patches, on the Program class.
void bind_program_patches(nb::class_<PyProgram>& program);
void bind_program(nb::module_& m);
void bind_project(nb::module_& m);
void bind_ambient(nb::module_& m);
void bind_catalog(nb::module_& m);
void bind_settings(nb::module_& m);
void bind_ai(nb::module_& m);
void bind_graph(nb::module_& m);
void bind_compare(nb::module_& m);
void bind_fid(nb::module_& m);
void bind_sarif(nb::module_& m);
void bind_jni(nb::module_& m);
/// p.diff(other) and the ProgramDiff it gives.
void bind_program_diff(nb::module_& m, nb::class_<PyProgram>& program);

}  // namespace geryon::script::detail
