#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/graph/digraph.hh"
#include "geryon/program/address.hh"
#include "geryon/program/functions.hh"

namespace geryon::listing {
class ListingModel;
}

// Calls: who calls whom, read one way for the call trees, the call graph explorer, the Graph
// menu's call graphs, scripts and the AI.
//
// - What counts as a call is a Filter: call references, a thunk folded into its target, external
//   functions, the computed calls the program has resolved (and calls through a pointer, an
//   import's), tail jumps, and functions whose address is taken (a vtable's or a callback's), each
//   a Kind of its own. callers() and callees() give each call with its sites, read lazily from the
//   program for one function at a time.
// - Ghidra's views, matched exactly: the Function Call Trees' children of a node
//   (incoming_children and outgoing_children, CallTreeProvider's IncomingCallNode and
//   OutgoingCallNode with their options), asked for node by node as a tree view opens them; and
//   the Function Call Graph's callers and callees (FunctionDB.getCallingFunctions and
//   getCalledFunctions) and its bow tie levels.
// - The call graph explorer: build_call_graph makes a graph::Digraph around a function from a
//   GraphRequest the UI keeps (caller and callee depths apart, each vertex opened or closed, "+N
//   more" where a vertex has more than it shows), with call counts and sites per edge and
//   recursion as strongly connected components. A CallIndex holds the whole program's calls for
//   the path finder (find_paths, paths_from_exports).
// - data_uses: the globals and strings a function refers to.
//
// How the views use it. Function Call Trees: a ListingReader over the document's listing; the
// root is tree_function(cursor) (popup_tree_function for References > Show Call Trees); opening a
// node asks incoming_children or outgoing_children of its function with the panel's TreeOptions,
// on any thread, and a node's icon is recursive where in_path; Expand Nodes to Depth Limit and the
// text filter load a node's children while loads_children. Each node's `sites` are the call
// sites to list under it. The explorer: the tab keeps a GraphRequest (and can save it), and
// builds the graph again from it whenever it changes or the program does; opening or closing a
// vertex sets `opened[entry].callers`/`callees`, a "+N more" badge adds to `more_callers` or
// `more_callees`. The path finder: a CallIndex built once per program change (cancellable, off
// the UI thread), then find_paths and paths_from_exports over it.
//
// Everything reads the program through a Reader: ListingReader reads a listing, a test gives its
// own. Nothing here keeps what it read, so a caller asks again when the program changes; reads
// are as safe from another thread as the listing's const reads are.

namespace geryon::analysis::calls {

using program::Address;
using program::Function;

// --- Reading a program --------------------------------------------------------------------------

/// A reference as the call API reads it: the stored reference and what its RefType says.
struct Ref {
  Address from, to;
  int op = 0;        ///< the operand index, -1 for the mnemonic
  int type = 0;      ///< the RefType's stored value
  bool primary = false;
  bool call = false;      ///< RefType.isCall
  bool jump = false;      ///< RefType.isJump
  bool computed = false;  ///< RefType.isComputed
  bool flow = false;      ///< RefType.isFlow
  bool write = false;     ///< RefType.isWrite
  [[nodiscard]] bool external() const { return to.valid() && to.space->type == program::SpaceType::External; }
};

/// What the call API reads of a program.
class Reader {
 public:
  virtual ~Reader() = default;

  /// Every function: memory functions by entry, then external ones (FunctionManager's order).
  [[nodiscard]] virtual std::vector<const Function*> functions() const = 0;
  /// A function by id (its symbol's), at an entry (memory or EXTERNAL: getFunctionAt), and
  /// holding an address (getFunctionContaining).
  [[nodiscard]] virtual const Function* function(std::int64_t id) const = 0;
  [[nodiscard]] virtual const Function* function_at(Address a) const = 0;
  [[nodiscard]] virtual const Function* function_containing(Address a) const = 0;
  /// The thunks of `f`, directly (getThunkFunctionIds: by id).
  [[nodiscard]] virtual std::vector<const Function*> thunks_of(const Function& f) const = 0;
  /// getName(false), or getName(true) with its namespaces ("std::vector::push_back",
  /// "libc.so.6::puts").
  [[nodiscard]] virtual std::string name(const Function& f, bool full) const = 0;
  /// The library an external function comes from ("<EXTERNAL>" where none is said); empty for a
  /// memory function.
  [[nodiscard]] virtual std::string library(const Function& f) const = 0;
  /// The external entry points (the exports), in address order.
  [[nodiscard]] virtual std::vector<Address> exports() const = 0;

  /// The references from [first, last] in getReferenceIterator's order: by address, each
  /// address's as stored. `visit` returns false to stop.
  virtual void references_from(Address first, Address last, const std::function<bool(const Ref&)>& visit) const = 0;
  /// getReferencesTo(a), in its order (the order they were made); entry points' are left out.
  [[nodiscard]] virtual std::vector<Ref> references_to(Address a) const = 0;
  /// The primary reference from operand `op` at `a` (getPrimaryReferenceFrom).
  [[nodiscard]] virtual std::optional<Ref> primary_reference(Address a, int op) const = 0;
  /// Whether an instruction starts at `a` whose flow type (overrides applied) is a call.
  [[nodiscard]] virtual bool is_call_instruction(Address a) const = 0;
  /// Whether an instruction holds `a`.
  [[nodiscard]] virtual bool in_instruction(Address a) const = 0;
  /// Defined data: what starts at `a` (Listing.getDataAt, though undefined bytes aren't data
  /// here: only a defined item's references are ever asked about), or what holds `a`.
  struct Data {
    Address start;
    bool pointer = false;  ///< Data.isPointer
  };
  [[nodiscard]] virtual std::optional<Data> data_at(Address a) const = 0;
  [[nodiscard]] virtual std::optional<Data> data_containing(Address a) const = 0;
  /// Data.hasStringValue, of the defined data starting at `start`.
  [[nodiscard]] virtual bool has_string(Address start) const = 0;
  /// getPrimarySymbol(a), stored or dynamic ("LAB_00401000"): its name (without namespaces) and
  /// whether it's a function's. None where there's no symbol.
  struct Symbol {
    std::string name;
    bool function = false;
  };
  [[nodiscard]] virtual std::optional<Symbol> primary_symbol(Address a) const = 0;
};

/// A Reader over a listing, which must outlive it.
class ListingReader final : public Reader {
 public:
  explicit ListingReader(const listing::ListingModel& listing);
  ~ListingReader() override;

  [[nodiscard]] std::vector<const Function*> functions() const override;
  [[nodiscard]] const Function* function(std::int64_t id) const override;
  [[nodiscard]] const Function* function_at(Address a) const override;
  [[nodiscard]] const Function* function_containing(Address a) const override;
  [[nodiscard]] std::vector<const Function*> thunks_of(const Function& f) const override;
  [[nodiscard]] std::string name(const Function& f, bool full) const override;
  [[nodiscard]] std::string library(const Function& f) const override;
  [[nodiscard]] std::vector<Address> exports() const override;
  void references_from(Address first, Address last, const std::function<bool(const Ref&)>& visit) const override;
  [[nodiscard]] std::vector<Ref> references_to(Address a) const override;
  [[nodiscard]] std::optional<Ref> primary_reference(Address a, int op) const override;
  [[nodiscard]] bool is_call_instruction(Address a) const override;
  [[nodiscard]] bool in_instruction(Address a) const override;
  [[nodiscard]] std::optional<Data> data_at(Address a) const override;
  [[nodiscard]] std::optional<Data> data_containing(Address a) const override;
  [[nodiscard]] bool has_string(Address start) const override;
  [[nodiscard]] std::optional<Symbol> primary_symbol(Address a) const override;

  [[nodiscard]] const listing::ListingModel& listing() const { return listing_; }

 private:
  struct Types;
  [[nodiscard]] Ref ref(const Address& from, const Address& to, int op, int type, bool primary) const;

  const listing::ListingModel& listing_;
  std::unique_ptr<Types> types_;  // what each RefType value is
};

/// Function.getThunkedFunction: `f`'s thunked function, or (`recursive`) the one at the end of
/// its thunks; none if `f` isn't a thunk.
[[nodiscard]] const Function* thunked(const Reader& r, const Function& f, bool recursive);
/// The function a thunk stands for (the end of its thunks), or `f` itself.
[[nodiscard]] const Function& resolved(const Reader& r, const Function& f);

// --- What counts as a call ----------------------------------------------------------------

/// How one function reaches another at a site.
enum class Kind : std::uint8_t {
  Direct,        ///< a call reference to its entry (a call-typed one, or any from a call instruction)
  Computed,      ///< a computed call the program has resolved (COMPUTED_CALL and the like)
  Pointer,       ///< a call through a pointer to it: an import's (IAT, GOT), a function pointer's
  Jump,          ///< a jump to its entry from another function: a tail call
  Thunk,         ///< a thunk to the function it thunks, where thunks aren't folded
  AddressTaken,  ///< its address taken: a reference to its entry that isn't a call (a vtable's, a callback's)
  Data,          ///< in a call graph, a function's reference to a global or a string (data_uses)
};

/// What counts, each on its own. The default is what call graphs mean by a call.
struct Filter {
  bool calls = true;          ///< Direct
  bool computed = true;       ///< Computed and Pointer
  bool externals = true;      ///< calls to external functions
  bool fold_thunks = true;    ///< a thunk is its target: a call to it calls the target, and its jump on is no call
  bool tail_jumps = false;    ///< Jump
  bool address_taken = false; ///< AddressTaken: only memory functions' (an import's pointers are how it's called)
};

/// A place one function calls another.
struct Site {
  Address from;  ///< the instruction (or the data, for an address taken) it's at
  Address to;    ///< where its reference goes: the entry, a thunk's entry or the pointer
  int op = 0;
  int type = -1;  ///< the reference's RefType value; -1 where there's no reference (a thunk's link)
  Kind kind = Kind::Direct;
  const Function* via = nullptr;  ///< the thunk called, where the call was folded into its target
};

/// One function's calls of another: every site, in address order.
struct Call {
  const Function* caller = nullptr;  ///< none for sites outside any function (data, undefined code)
  const Function* callee = nullptr;
  std::vector<Site> sites;
  /// The number of calls: the addresses called from (one instruction's two references count once).
  [[nodiscard]] std::size_t count() const;
  /// Whether every site is of `kind`, as an edge drawn dashed is all AddressTaken.
  [[nodiscard]] bool only(Kind kind) const;
  [[nodiscard]] bool has(Kind kind) const;
};

/// The calls `f` makes, one per callee, in the order it first calls each. With fold_thunks, a
/// call to a thunk is a call to its target (Site::via says which thunk). Not folding, a thunk's
/// call is its thunked function, Kind::Thunk (at its entry if no reference says so).
[[nodiscard]] std::vector<Call> callees(const Reader& r, const Function& f, const Filter& filter = {});
/// The calls of `f`, one per caller, by their first sites; calls from outside any function are
/// one more Call with no caller. With fold_thunks, calls to its thunks too (a thunk's own jump on
/// to it isn't one); not folding, its thunks are callers, Kind::Thunk. A call through a pointer
/// to `f` (Kind::Pointer) is found from the pointer's reference to `f`, and its site is the call's
/// reference to the pointer.
///
/// Neither resolves `f` itself: asked about a thunk, they answer for the thunk (its jump on isn't
/// a call, folding). What shows a thunk as its target asks about resolved(f).
[[nodiscard]] std::vector<Call> callers(const Reader& r, const Function& f, const Filter& filter = {});

// --- Function Call Trees, as Ghidra's -------------------------------------------------------

/// CallTreeOptions as Ghidra means them. Ghidra's own copy() leaves Filter Non-calls out, so
/// changing any other option turns it off while its button stays pressed, and a tool without
/// saved state starts with it off under a pressed button (its field's default is false, the
/// button's and the saved state's true). Here each option stands alone and Filter Non-calls
/// starts on.
struct TreeOptions {
  int depth = 5;                  ///< Recurse Depth: how far Expand Nodes to Depth Limit and the tree's filter load
  bool filter_duplicates = true;  ///< Unify Functions: one node per function
  bool filter_non_calls = true;   ///< Filter Non-calls: only call references
  bool filter_thunks = false;     ///< Filter Thunks: a thunk shown as its target
  bool show_namespace = false;    ///< Show Namespace: names only (external nodes never have it)
};

/// A node's class: IncomingCallNode, OutgoingCallNode, ExternalCallNode or DeadEndNode.
enum class NodeKind : std::uint8_t { Incoming, Outgoing, External, DeadEnd };

/// A call tree node, as Ghidra makes it.
struct TreeNode {
  NodeKind kind = NodeKind::Outgoing;
  const Function* function = nullptr;  ///< getRemoteFunction: the caller (incoming) or the callee; none for a dead end
  Address source;     ///< getSourceAddress: the call site, in the caller (a thunk's entry for its thunk node)
  Address target;     ///< a dead end's reference's address (getRemoteAddress); else the function's entry
  bool call = false;  ///< isCallReference ("Called from" or "Referenced from", and the icon)
  std::string name;   ///< getName, with namespaces as the options say
  /// Every source of the references this node stands for, in address order: with Unify
  /// Functions on, the call sites Ghidra drops; the node's own source otherwise.
  std::vector<Address> sites;
  /// Whether it can be opened (incoming and outgoing nodes; external nodes and dead ends can't).
  [[nodiscard]] bool expandable() const { return kind == NodeKind::Incoming || kind == NodeKind::Outgoing; }
};

/// A node's children, in Ghidra's order: by source address, a non-call before a call at the same
/// address. Among nodes for different functions at one address and of one kind Ghidra's order is
/// its HashMap's (by identity hash, so no order); here they come in the order they're met.
struct TreeChildren {
  std::vector<TreeNode> nodes;
  /// Where Ghidra's generateChildren throws instead (a NullPointerException: a call through a
  /// pointer that refers to nothing, in getExternalFunctionTempHackWorkaround, or an external
  /// reference to an address with no symbol), what it throws; the children are then what it
  /// would give without the throw.
  std::optional<std::string> ghidra_fails;
};

/// What expanding an incoming node for `f` (or the Incoming tree's root) shows: the functions
/// referring to its entry and, unless Filter Thunks, its thunks; with Filter Thunks, the
/// references to its thunks as if to it. (With Filter Thunks and `f` a thunk Ghidra looks at the
/// end of its thunks, yet reads the references to `f`'s own entry rather than to that function's:
/// kept.)
[[nodiscard]] TreeChildren incoming_children(const Reader& r, const Function& f, const TreeOptions& options = {});
/// What expanding an outgoing node for `f` (or the Outgoing tree's root) shows: what each
/// reference from its body goes to (a function, an external through a pointer, or a dead end
/// where a call goes nowhere known); a thunk's one child is its thunked function, through a
/// THUNK reference that isn't a call, which Filter Non-calls hides (kept, as Ghidra does).
[[nodiscard]] TreeChildren outgoing_children(const Reader& r, const Function& f, const TreeOptions& options = {});
/// The roots' names: "Incoming References - name" (never with namespaces) and "Outgoing
/// References - name" (with them as the options say).
[[nodiscard]] std::string incoming_root_name(const Reader& r, const Function& f);
[[nodiscard]] std::string outgoing_root_name(const Reader& r, const Function& f, const TreeOptions& options = {});
/// Whether Expand Nodes to Depth Limit (and the tree's filter) loads a node's children: `length`
/// is its path's length, the root's 1 (CallNode.loadAll). It stops at a recursive node too
/// (in_path); opening a node by hand always loads it.
[[nodiscard]] inline bool loads_children(int length, const TreeOptions& options) { return length <= options.depth; }
/// Whether a node's function is already on its path (functionIsInPath, Ghidra's recursive icon):
/// `path` is the functions of the nodes above it, the root's first.
[[nodiscard]] bool in_path(const std::vector<const Function*>& path, const Function* f);
/// The function the trees show for a location: the one holding it, else the one the code there
/// refers to (CallTreeProvider.setLocation); the References > Show Call Trees popup prefers the
/// one referred to (CallTreePlugin.getFunction).
[[nodiscard]] const Function* tree_function(const Reader& r, Address a);
[[nodiscard]] const Function* popup_tree_function(const Reader& r, Address a);

// --- Function Call Graph, as Ghidra's ---------------------------------------------------------------

/// FunctionDB.getCallingFunctions and getCalledFunctions, as the Function Call Graph and the bow
/// tie ask them: call references only, to `f`'s entry from inside a function, or from its body
/// to a function's entry; each function once, by entry.
[[nodiscard]] std::vector<const Function*> calling_functions(const Reader& r, const Function& f);
[[nodiscard]] std::vector<const Function*> called_functions(const Reader& r, const Function& f);

/// FcgProvider's bow tie, every level opened: the source's callers a level at a time, then its
/// callees, each function on the level it's first found at (callers first, as installGraph opens
/// them), each level by entry as BowTieLayout sorts one.
struct BowTie {
  std::vector<std::vector<const Function*>> callers;  ///< [0]: the direct callers
  std::vector<std::vector<const Function*>> callees;
  /// The functions with more than kGhidraLimit callers (callees), which Ghidra grays and won't
  /// open (FcgProvider.MAX_REFERENCES). Opened here all the same (a threshold, not a cap).
  std::vector<const Function*> too_many_callers, too_many_callees;
};
inline constexpr std::size_t kGhidraLimit = 100;
[[nodiscard]] BowTie bow_tie(const Reader& r, const Function& source, int caller_levels, int callee_levels);

// --- The call graph explorer --------------------------------------------------------------------

/// A function's globals and strings: what its body refers to that isn't code (defined data,
/// whole, or undefined memory), each with where it's referred to.
struct DataUse {
  Address address;     ///< the data's start, or the address where nothing is defined
  bool string = false; ///< defined data with a string value
  std::vector<Address> sites;
};
/// Those of `f`'s body, by first site; strings, the rest, or both.
[[nodiscard]] std::vector<DataUse> data_uses(const Reader& r, const Function& f, bool strings = true, bool globals = true);

/// How the explorer draws: which calls, how far, how much.
struct ExplorerOptions {
  Filter filter;
  int caller_depth = 1;          ///< levels of callers opened from the center
  int callee_depth = 1;
  std::size_t per_vertex = 100;  ///< how many of its callers (callees) a vertex shows; the rest are its "+N more"
  bool group_externals = false;  ///< external functions as one vertex per library
  /// Leave out functions with more callers than this (memcpy, a logger); 0 leaves none out.
  std::size_t hide_degree = 0;
  /// And these: library functions Function ID named, say.
  std::function<bool(const Function&)> hide;
  bool data = false;             ///< the globals and strings each function whose callees are open uses
  bool strings_only = false;     ///< of those, only strings
};

enum class Direction : std::uint8_t { Callers, Callees };

/// What the explorer shows, as the UI keeps it (and can save): the center, the options, and
/// each function opened or closed against what the depths say, or shown further past per_vertex.
struct GraphRequest {
  Address center;  ///< a function's entry
  ExplorerOptions options;
  struct Open {
    std::optional<bool> callers, callees;  ///< none: as the depths say
    std::size_t more_callers = 0, more_callees = 0;  ///< shown past per_vertex
  };
  std::map<Address, Open> opened;  ///< by entry
};

/// A call graph around a function, as the explorer draws it.
struct CallGraph {
  struct Vertex {
    enum class Kind : std::uint8_t { Function, Library, Data };
    Kind kind = Kind::Function;
    const Function* function = nullptr;  ///< a Function's
    std::string library;                 ///< a Library's name; an external function's library
    Address data;                        ///< a Data vertex's address
    bool string = false;                 ///< a Data vertex is a string
    /// Its level, Ghidra's bow tie's rows: 0 the center, -n callers n calls away, +n callees (and
    /// what a vertex at n uses, at n + 1).
    int level = 0;
    bool callers_open = false, callees_open = false;
    std::size_t callers = 0, callees = 0;  ///< how many distinct ones it has, under the filter
    /// Of those, how many aren't drawn because of per_vertex: the "+N more" badges.
    std::size_t more_callers = 0, more_callees = 0, more_data = 0;
    int recursion = -1;  ///< its index in CallGraph::recursion, or -1
  };
  struct Edge {
    /// The sites (for a Library vertex, every call to its functions; for a Data vertex, the
    /// references, Kind::Data).
    Call call;
    /// Joins a vertex and one a level further out on the same side, or touches the center
    /// (FcgEdge.isDirectEdge); the others (Ghidra's "indirect" edges) are drawn apart.
    bool direct = true;
  };
  graph::Digraph graph;
  std::vector<Vertex> vertices;  ///< per graph vertex
  std::vector<Edge> edges;       ///< per graph edge
  graph::Vertex center = graph::kNoVertex;
  /// Recursion: each strongly connected component that has a cycle (two functions or more, or
  /// one that calls itself), its vertices in order, for drawing folded.
  std::vector<std::vector<graph::Vertex>> recursion;
  /// The vertex of a function (by entry), or kNoVertex.
  [[nodiscard]] graph::Vertex vertex_of(Address entry) const;
};

/// The graph a request describes; none if no function starts at its center. Vertices are met in
/// order: the center, then a level of callers and a level of callees at a time, each vertex's in
/// callers()/callees() order; one vertex per function, at the level it's first met; an edge for
/// every call between drawn functions. A caller-side vertex opens only callers and a callee-side
/// one only callees, as Ghidra's bow tie.
[[nodiscard]] std::optional<CallGraph> build_call_graph(const Reader& r, const GraphRequest& request);

// --- The whole program: the path finder -----------------------------------------------------------

/// Every call in a program under a filter, as a graph: a vertex per function (functions()'s
/// order), an edge per caller and callee with the number of calls. Folding thunks, a thunk has no
/// edges. Building reads every reference from every function's body once.
class CallIndex {
 public:
  [[nodiscard]] static CallIndex build(const Reader& r, const Filter& filter = {}, const std::atomic<bool>* cancel = nullptr);

  [[nodiscard]] const graph::Digraph& graph() const { return graph_; }
  [[nodiscard]] const Function* function(graph::Vertex v) const { return functions_[v]; }
  [[nodiscard]] graph::Vertex vertex_of(const Function& f) const;
  /// The number of calls along an edge (Call::count).
  [[nodiscard]] std::size_t count(graph::EdgeId e) const { return counts_[e]; }
  /// Whether a function is exported (an external entry point at its entry).
  [[nodiscard]] bool exported(graph::Vertex v) const { return exported_[v]; }
  [[nodiscard]] const Filter& filter() const { return filter_; }

 private:
  graph::Digraph graph_;
  std::vector<const Function*> functions_;
  std::map<std::int64_t, graph::Vertex> by_id_;
  std::vector<std::size_t> counts_;
  std::vector<bool> exported_;
  Filter filter_;
};

/// Paths from one function to another through waypoints, as IDA 9.4's Pathfinder asks.
struct PathQuery {
  const Function* from = nullptr;
  const Function* to = nullptr;
  std::vector<const Function*> through;   ///< waypoints, met in this order
  std::vector<const Function*> excluded;  ///< never on a path
  int max_depth = 12;           ///< the most calls on a path
  bool shortest = false;        ///< only the shortest paths
  std::size_t max_paths = 200;  ///< the most paths given
  /// The most steps the search takes before it stops, said by PathResult::cut; bounds a query
  /// over a dense graph whose paths are few.
  std::size_t max_steps = 5'000'000;
};
struct PathResult {
  /// Each path's functions, from `from` to `to`, fewest calls first.
  std::vector<std::vector<const Function*>> paths;
  bool cut = false;  ///< more paths may exist: max_paths or max_steps was reached
};
/// Simple paths (no function twice), the waypoints in order, the excluded left out, at most
/// max_depth calls, shortest first. A breadth-first search back from each waypoint (and `to`)
/// gives each function's distance to it; then for each length from the shortest up (only the
/// shortest with `shortest`), a depth-first search takes a call only while what's left can
/// still reach the waypoints and `to` in the calls the length leaves, so it doesn't wander
/// where no path is. Listing paths rather than finding one is what's asked; distances keep the
/// listing to the paths (and to the few branches a path can't use because it would meet a
/// function twice).
[[nodiscard]] PathResult find_paths(const CallIndex& index, const PathQuery& query, const std::atomic<bool>* cancel = nullptr);
/// What reaches `to` from an export: for each exported function that reaches it within
/// max_depth calls (excluded left out), one shortest path, fewest calls first, then by address.
[[nodiscard]] PathResult paths_from_exports(const CallIndex& index, const Function& to, int max_depth = 12, std::size_t max_paths = 200,
                                            const std::vector<const Function*>& excluded = {});

}  // namespace geryon::analysis::calls
