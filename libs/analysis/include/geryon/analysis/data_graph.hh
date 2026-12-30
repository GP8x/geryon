#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/graph/attributed.hh"
#include "geryon/program/address.hh"

// The Data Graph (Ghidra's DataGraph plugin): a data item explored by its references. It starts as
// one vertex, the outermost data holding where it's opened; each vertex is a code unit (a top-level
// data item, undefined bytes among them, or an instruction), and every vertex but the first was
// reached from another, its source, so the vertices make a tree that lays the graph out and says
// what goes when a vertex is closed. A data vertex shows its components as a tree of rows;
// references are followed from one row (its pointer's value and the references from its address),
// from every row at once, or to the item (its address and the addresses inside it). An edge goes
// from the referring unit to the one referred to, one per pair, with every reference it stands for
// and its type. Code is a dead end, as in Ghidra. Which vertices and edges a start and its
// expansions give is DegController's exactly, checked by tools/oracle/graphs/data-graph-check.py,
// except where it is done as Ghidra means: no 50 at a time (a depth instead), and a reference from
// no code unit (an entry point's) left out where Ghidra throws.

namespace geryon::listing {
class ListingModel;
}

namespace geryon::analysis {

/// What the Data Graph reads of a program, as DegController and its rows ask it.
class DataGraphReader {
 public:
  virtual ~DataGraphReader() = default;

  /// A code unit: where it starts and ends, and whether it's an instruction.
  struct Unit {
    program::Address start, last;
    bool instruction = false;
  };
  /// getCodeUnitContaining: none outside memory.
  [[nodiscard]] virtual std::optional<Unit> unit_containing(program::Address a) const = 0;

  /// A data item or one of its components (Data, DataComponent), as a row shows it.
  struct Item {
    program::Address address;
    int length = 1;
    std::int64_t type = 0;  ///< 0: undefined
    std::string name;       ///< getFieldName: a member's, "[i]" for an element, empty at the top
    std::string value;      ///< getDefaultValueRepresentation
    std::string type_name;  ///< its type's getDisplayName
    int components = 0;     ///< getNumComponents
    bool array = false;     ///< its type is an array (not one under a typedef)
    bool pointer = false;   ///< isPointer
    /// getValue, where it's an Address (a pointer's).
    std::optional<program::Address> value_address;
  };
  /// The code unit at `top` (data, defined or not), or a component of it by its path; and an
  /// item's components (getComponent of each), all at once. Without `text`, an item's name, value
  /// and type name are left empty, for walks that don't show them.
  [[nodiscard]] virtual std::optional<Item> item(program::Address top, const std::vector<int>& path, bool text = true) const = 0;
  [[nodiscard]] virtual std::vector<Item> children(program::Address top, const std::vector<int>& path, bool text = true) const = 0;

  /// A reference as the reference manager has it; `from` is invalid for an entry point's.
  struct Ref {
    program::Address from, to;
    std::string type;  ///< the RefType's name: "DATA", "READ", "UNCONDITIONAL_CALL" …
  };
  /// getReferencesFrom(a) and getReferencesTo(a) (an entry point's included), in their order.
  [[nodiscard]] virtual std::vector<Ref> references_from(program::Address a) const = 0;
  [[nodiscard]] virtual std::vector<Ref> references_to(program::Address a) const = 0;
  /// getReferenceDestinationIterator over [first, last]: the addresses there referred to, in order.
  [[nodiscard]] virtual std::vector<program::Address> referenced(program::Address first, program::Address last) const = 0;

  /// What a vertex's title says: Data.getLabel (the primary symbol's name; empty for none), and a
  /// code vertex's label: the function holding it, "+ n" past its entry, else the address.
  [[nodiscard]] virtual std::string label(program::Address a) const = 0;
  [[nodiscard]] virtual std::string code_label(program::Address a) const = 0;
  /// Address.toString(false, false), as a title shows it.
  [[nodiscard]] virtual std::string address_text(program::Address a) const = 0;
  /// DataDegVertex.hash of the data at `top`'s type: its length and name, a composite's members'
  /// types folded in; what says the type changed.
  [[nodiscard]] virtual std::uint64_t type_hash(program::Address top) const = 0;
};

/// A DataGraphReader over a listing, which must outlive it.
[[nodiscard]] std::unique_ptr<DataGraphReader> listing_data_graph_reader(const listing::ListingModel& listing);

/// A row of a data vertex: an item, or a group of an array's elements (Ghidra shows an array of
/// more than 100 elements as groups of 100, groups of those by 100 again, and so on).
struct DataRowKey {
  std::vector<int> path;  ///< the item's, or the array's for a group
  int group_start = -1;   ///< a group's first element; -1 for an item
  int group_count = 0;
  auto operator<=>(const DataRowKey&) const = default;
};
struct DataRow {
  DataRowKey key;
  int indent = 0;
  std::string name, value, type;
  program::Address address;
  bool expandable = false;
  bool expanded = false;
  /// Its references can be followed: it points to something in the program, or something refers
  /// from its address (ComponentDataRowObject.hasOutgoingReferences, but for a null pointer).
  bool outgoing = false;
};
/// A data item's rows with `expanded` open (DataTrableRowModel): the item itself first.
[[nodiscard]] std::vector<DataRow> data_rows(const DataGraphReader& reader, program::Address top, const std::set<DataRowKey>& expanded);
/// The keys under a row, all the way down (Expand All, Expand Fully), stopping at `limit` keys.
[[nodiscard]] std::vector<DataRowKey> data_row_descendants(const DataGraphReader& reader, program::Address top, const DataRowKey& from, std::size_t limit);

/// A data item explored by its references: DegController's DataExplorationGraph.
class DataExploration {
 public:
  struct Vertex {
    program::Address address;  ///< its code unit's start
    bool code = false;         ///< an instruction (CodeDegVertex), else data (DataDegVertex)
    int source = -1;           ///< the vertex it was reached from; -1 for the root
    bool removed = false;
  };
  /// One reference an edge stands for: from the item at `from_path` in the edge's start (an
  /// instruction's: empty), to `to` in its end.
  struct Reference {
    std::vector<int> from_path;
    program::Address from, to;
    std::string type;  ///< the RefType's name; "POINTER" for a pointer's value nothing refers by
  };
  struct Edge {
    int from = 0, to = 0;
    std::vector<Reference> refs;
    bool removed = false;
  };

  /// The graph of the outermost data holding `a` (getTopLevelData of the data there), alone;
  /// none where there's no data.
  [[nodiscard]] static std::optional<DataExploration> start(const DataGraphReader& reader, program::Address a);

  [[nodiscard]] const std::vector<Vertex>& vertices() const { return vertices_; }
  [[nodiscard]] const std::vector<Edge>& edges() const { return edges_; }
  [[nodiscard]] int root() const { return root_; }
  /// The vertex of the code unit starting at `a` (data or code), or -1.
  [[nodiscard]] int find(program::Address a) const;
  /// The live edge from one vertex to another, or -1.
  [[nodiscard]] int edge_between(int from, int to) const;
  [[nodiscard]] std::size_t live_vertices() const;

  // Ghidra's actions. Each returns the vertices it added.
  /// The references from one row of a data vertex (the pointer button): addOutGoingReferences.
  std::vector<int> add_outgoing(const DataGraphReader& reader, int v, const std::vector<int>& path);
  /// Add All Outgoing References: every leaf row's (showAllOutgoingReferences), then the same
  /// from each data vertex that added, `depth` levels deep (0: until nothing new).
  std::vector<int> add_all_outgoing(const DataGraphReader& reader, int v, int depth = 1);
  /// Add All Incoming References: what refers to the item, at its start and inside it
  /// (getXReferences and getOffcutXReferences), then the same of each data vertex that added,
  /// `depth` levels deep. A reference from no code unit (an entry point's) is left out, and
  /// ghidra_fails() says so: Ghidra's NullPointerException.
  std::vector<int> add_all_incoming(const DataGraphReader& reader, int v, int depth = 1);
  /// Delete Vertices: each vertex and its descendants (the root is never removed).
  void remove(const std::vector<int>& vs);
  /// Set Vertex as Original Source: the sources found again breadth first from `v`.
  void set_root(int v);
  /// The vertices whose sources lead back through `v` (getDescendants).
  [[nodiscard]] std::vector<int> descendants(int v) const;
  /// After the program changed (DegController.refreshGraph): a vertex whose code unit is gone,
  /// or isn't what it was, goes with its descendants; a data vertex whose type changed (by its
  /// hash, with `check_types`) keeps no edges out: what they lead to goes, or it does. True if
  /// anything went.
  bool refresh(const DataGraphReader& reader, bool check_types);
  /// Where Ghidra's action would have thrown, why (the first time): "no code unit at …".
  [[nodiscard]] const std::optional<std::string>& ghidra_fails() const { return fails_; }
  void clear_ghidra_fails() { fails_.reset(); }

  /// The path of the innermost item starting at `a` inside a data vertex's item
  /// (DegController.findComponentPath), for an incoming edge's row.
  [[nodiscard]] static std::vector<int> path_at(const DataGraphReader& reader, program::Address top, program::Address a);

  /// The graph as an attributed graph, for export: each vertex's "Address", "VertexType" (Data
  /// or Instruction), "Name" (its title) and "DataType"; each edge's "EdgeType" (its references'
  /// types) and "Fields".
  [[nodiscard]] graph::AttributedGraph attributed(const DataGraphReader& reader, const std::string& title) const;

 private:
  int vertex_for(const DataGraphReader::Unit& unit, int source, bool& added);
  int edge_for(int from, int to, bool& added);
  /// addDestinationVertex: the code unit holding `to` reached from `source`'s item at `path`.
  int destination(const DataGraphReader& reader, int source, const std::vector<int>& path, program::Address from, program::Address to, const std::string& type,
                  std::vector<int>& added);
  /// doAddOutGoingReferences of one item.
  void outgoing_of(const DataGraphReader& reader, int v, const std::vector<int>& path, const DataGraphReader::Item& item, std::vector<int>& added);
  void all_outgoing(const DataGraphReader& reader, int v, std::vector<int>& added);
  void all_incoming(const DataGraphReader& reader, int v, std::vector<int>& added);

  std::vector<Vertex> vertices_;
  std::vector<Edge> edges_;
  std::map<program::Address, int> by_address_;
  std::map<std::pair<int, int>, int> by_pair_;
  std::map<int, std::uint64_t> type_hashes_;  ///< data vertices' types, as they were
  int root_ = 0;
  std::optional<std::string> fails_;
};

}  // namespace geryon::analysis
