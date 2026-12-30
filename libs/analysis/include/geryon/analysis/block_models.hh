#pragma once

#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "geryon/analysis/blocks.hh"

// Ghidra's code block models (ghidra.program.model.block): the simple and basic blocks and the four
// subroutine models, each as its CodeBlockModel gives them, and the selections the CodeBrowser
// makes with them (Select Subroutine, Select Dead Subroutines and Scoped Flow). They keep Ghidra's
// quirks: what each model has found decides some of what it finds next, as Ghidra's caches do, so a
// model is asked in the order Ghidra would be asked.

namespace geryon::analysis {

class BlockModel;

/// A block of any of the models (CodeBlock): its starts, in order, and its body.
struct ModelBlock {
  BlockModel* model = nullptr;           ///< the model that made it (getModel)
  std::vector<program::Address> starts;  ///< in order (CodeBlockImpl sorts them)
  program::AddressSet body;
  bool external = false;                 ///< ExtCodeBlockImpl: an external address's
  const CodeBlock* simple = nullptr;     ///< for the simple and basic models, their own block

  [[nodiscard]] program::Address first_start() const { return starts.front(); }
  [[nodiscard]] program::Address min() const { return body.first(); }
  [[nodiscard]] program::Address max() const { return body.last(); }
  [[nodiscard]] bool contains(program::Address a) const { return body.contains(a); }
};

/// A flow from one block to another (CodeBlockReference): the flow type, the address in the
/// source that flows (the referent) and where it flows to in the destination (the reference).
/// Either block may be left for when it's asked for, as Ghidra leaves it.
struct BlockReference {
  const ModelBlock* source = nullptr;
  const ModelBlock* destination = nullptr;
  std::string type;
  program::Address referent, reference;
};

/// getSourceBlock and getDestinationBlock: the block, else the one holding the address in the
/// model of the block it has (the simple models make one up where there's none, and keep it).
[[nodiscard]] const ModelBlock* source_block(const BlockReference& ref);
[[nodiscard]] const ModelBlock* destination_block(const BlockReference& ref);
/// getSourceAddress and getDestinationAddress: that block's first start, else the address.
[[nodiscard]] program::Address source_address(const BlockReference& ref);
[[nodiscard]] program::Address destination_address(const BlockReference& ref);

/// CodeBlockIterator. As Ghidra's, one may say there's a next block and give none (an external
/// address in a set, with a model that leaves externals out).
class BlockIterator {
 public:
  virtual ~BlockIterator() = default;
  [[nodiscard]] virtual bool has_next() = 0;
  /// The next block (none at the end).
  [[nodiscard]] virtual const ModelBlock* next() = 0;
};

/// CodeBlockModel. A model lasts as long as the listing doesn't change, and keeps every block it
/// makes for as long as it lasts.
class BlockModel {
 public:
  explicit BlockModel(listing::ListingModel& listing) : listing_(listing) {}
  virtual ~BlockModel() = default;
  BlockModel(const BlockModel&) = delete;
  BlockModel& operator=(const BlockModel&) = delete;

  /// getName(): "Simple Block", "Multiple Entry" …
  [[nodiscard]] virtual std::string_view name() const = 0;
  /// getCodeBlockAt: the block with a start at `a` (its first, for the simple models).
  [[nodiscard]] virtual const ModelBlock* block_at(program::Address a) = 0;
  /// getCodeBlocksContaining(address) and getFirstCodeBlockContaining.
  [[nodiscard]] virtual std::vector<const ModelBlock*> blocks_containing(program::Address a) = 0;
  [[nodiscard]] virtual const ModelBlock* first_block_containing(program::Address a) = 0;
  /// getCodeBlocks (over memory) and getCodeBlocksContaining(set), in Ghidra's order.
  [[nodiscard]] virtual std::unique_ptr<BlockIterator> blocks() = 0;
  [[nodiscard]] virtual std::unique_ptr<BlockIterator> blocks_overlapping(const program::AddressSet& set) = 0;
  /// CodeBlock.getName, getFlowType, getSources and getDestinations.
  [[nodiscard]] virtual std::string block_name(const ModelBlock& block) = 0;
  [[nodiscard]] virtual std::string flow_type(const ModelBlock& block) = 0;
  [[nodiscard]] virtual std::vector<BlockReference> sources(const ModelBlock& block) = 0;
  [[nodiscard]] virtual std::vector<BlockReference> destinations(const ModelBlock& block) = 0;
  /// getBasicBlockModel: the simple model the subroutines are made of (the simple models'
  /// own selves).
  [[nodiscard]] virtual BlockModel& basic_block_model() = 0;
  [[nodiscard]] virtual bool allows_overlap() const = 0;
  [[nodiscard]] virtual bool externals_included() const = 0;
  /// CodeBlockReferenceImpl's made-up block of one address, which only the simple models make.
  [[nodiscard]] virtual const ModelBlock* made_up(program::Address) { return nullptr; }

  [[nodiscard]] listing::ListingModel& listing() { return listing_; }

 protected:
  /// A new block of this model's, kept as long as the model; its starts are put in order.
  const ModelBlock* make(std::vector<program::Address> starts, program::AddressSet body, bool external = false, const CodeBlock* simple = nullptr);
  /// The primary symbol's name at `a` (getPrimarySymbol(a).getName()), with its namespaces
  /// if `full`; none where there's no symbol.
  [[nodiscard]] std::optional<std::string> symbol_name(program::Address a, bool full = false) const;

  listing::ListingModel& listing_;

 private:
  std::deque<ModelBlock> blocks_;
};

/// Ghidra's names for the models, as the block model service registers them.
inline constexpr std::string_view kSimpleBlockModel = "Simple Block";
inline constexpr std::string_view kBasicBlockModel = "Basic Block";
inline constexpr std::string_view kMultipleEntryModel = "Multiple Entry";
inline constexpr std::string_view kOverlappedCodeModel = "Overlapped Code";
inline constexpr std::string_view kIsolatedEntryModel = "Isolated Entry";
inline constexpr std::string_view kPartitionedCodeModel = "Partitioned Code";

/// Every model, the two block models then the subroutine models.
[[nodiscard]] const std::vector<std::string_view>& block_model_names();
/// BlockModelService.getAvailableModelNames: the subroutine models, the default (Multiple Entry)
/// first, then the others by name; and the block models the service has (only Simple Block:
/// Basic Block isn't registered there).
[[nodiscard]] std::vector<std::string_view> subroutine_model_names();
[[nodiscard]] std::vector<std::string_view> service_block_model_names();
/// Whether a model by that name is a subroutine model.
[[nodiscard]] bool is_subroutine_model(std::string_view name);
/// A new model by its name (getNewModelByName, though Basic Block is had too); none for a name
/// that isn't one's. `include_externals` makes an external address a block of its own.
[[nodiscard]] std::unique_ptr<BlockModel> make_block_model(listing::ListingModel& listing, std::string_view name, bool include_externals = false);

/// SelectByFlowPlugin's Select Subroutine: every subroutine of `model` the set overlaps, whole.
/// Ghidra's service gives a new model each time, which `model` should be.
[[nodiscard]] program::AddressSet select_subroutines(BlockModel& model, const program::AddressSet& start);
/// Select Dead Subroutines: those of them nothing refers to at any of their starts; an exported
/// entry point counts as a reference, as Ghidra counts it. Ghidra's action uses all of memory
/// when nothing is selected.
[[nodiscard]] program::AddressSet select_dead_subroutines(BlockModel& model, const program::AddressSet& start);

/// SelectByScopedFlowPlugin's selection from `location`: the basic blocks of the function holding
/// it (as Ghidra's graph has them, edges to blocks of the function only) that `location`'s block
/// dominates (Forward Scoped Flow: every way to them from the function's sources passes through
/// it) or post-dominates (Reverse: every way from them to an exit does).
struct ScopedFlow {
  program::AddressSet set;
  /// Where Ghidra's plugin throws instead of selecting (a UI bug fixed here), what it throws:
  /// "no source" (every block is flowed to from the function, as when the entry is a loop's
  /// target and no block is dead), "no sink" (every block flows on in the function), or
  /// "unreachable" (some block isn't reached from the sources, or for Reverse doesn't reach an
  /// exit). The selection is then the sensible one (see scoped_flow_vertices).
  std::optional<std::string> ghidra_fails;
};
/// None where Ghidra warns "Cursor Must Be In a Function": no function holds `location`, or no
/// instruction starts there.
[[nodiscard]] std::optional<ScopedFlow> select_scoped_flow(listing::ListingModel& listing, program::Address location, bool forward);

/// Scoped flow over a graph of `n` vertices: those `from` dominates (`forward`) or post-dominates,
/// `from` among them, in order. As Ghidra (ChkDominanceAlgorithm), the root is the graph's one
/// source, or a dummy before all of them (for Reverse, its sinks, after them). Where Ghidra
/// throws, the sources are those and `entry` too when they don't reach it (Forward; for Reverse
/// the sinks as they are), and a block they don't reach (or that reaches no sink) is dominated
/// by nothing but itself. `fails` is set as ScopedFlow::ghidra_fails.
[[nodiscard]] std::vector<int> scoped_flow_vertices(int n, const std::vector<std::pair<int, int>>& edges, int from, int entry, bool forward,
                                                    std::optional<std::string>* fails = nullptr);

/// PartitionCodeSubModel's partition of a graph (partitionGraph): starting from the vertices
/// nothing flows to, a vertex reached from two of them becomes a source of its own, its edges
/// in cut, until none is; then the weakly connected parts, in the order of their first vertex.
/// `tagged` says which vertices were entries to start with. Each part is its vertices and its
/// entry (the last tagged one, or -1 for none).
struct Partition {
  std::vector<int> vertices;
  int entry = -1;
};
[[nodiscard]] std::vector<Partition> partition_graph(int n, const std::vector<std::pair<int, int>>& edges, std::vector<bool> tagged);

}  // namespace geryon::analysis
