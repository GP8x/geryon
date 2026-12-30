#pragma once

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/writer.hh"
#include "geryon/decomp/marshal.hh"
#include "geryon/decomp/process.hh"
#include "geryon/decomp/specs.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/pseudo_disassembler.hh"

namespace geryon::program {
struct DefinedData;
struct Function;
struct Symbol;
}  // namespace geryon::program

namespace geryon::decomp {

class ComputedPayloads;
class InjectLibrary;
class TypeEncoder;

/// What a decompile gives (DecompileResults): the decompiler's raw answer, and its message.
struct Decompiled {
  enum class Status { Ok, Error, Timeout, Stopped };
  Status status = Status::Ok;
  std::string output;  ///< the packed <doc>, empty if it failed
  std::string error;   ///< what the decompiler had to say about it
};

/// One option of the decompiler's list (DecompileOptions.appendOption).
struct DecompileOption {
  std::string element, p1, p2, p3;
};

/// What a decompile is asked to do and to send back.
/// As a protoeval option, what DecompileOptions.grabFromProgram finds: the compiler spec's
/// <eval_current_prototype>, or the default model.
inline constexpr std::string_view kCompilerSpecEvaluation = "compiler spec";

struct DecompileSetup {
  std::vector<DecompileOption> options;
  bool syntax_tree = true;
  std::optional<std::chrono::milliseconds> timeout = {};  ///< other than the pool's
  bool debug_dump = false;  ///< the output is the Debug Function Decompilation file, not the decompile
  bool c_code = true;       ///< toggleCCode
  std::string style = "decompile";  ///< setSimplificationStyle
  bool jump_loads = false;  ///< toggleJumpLoads: where a jump table's values were read from
  bool default_signature = false;  ///< the function's own signature isn't told, as if its source were DEFAULT
  [[nodiscard]] std::string fingerprint() const;
};

/// What every decompiler of a program reads, made once.
struct DecompilerShared {
  std::vector<program::Comment> comments;  ///< by address
  std::map<std::string, std::vector<const program::Symbol*>, std::less<>> names;
  /// HighFunction.grabOverrides: what a function's "override" namespace holds.
  struct JumpTable {
    program::Address branch;
    std::vector<program::Address> destinations;
    int format = 0;
  };
  struct Overrides {
    std::vector<JumpTable> jump_tables;
    std::vector<std::pair<program::Address, std::int64_t>> prototypes;  ///< where, and the signature
  };
  std::map<std::int64_t, Overrides> overrides;  ///< by the function's symbol
  std::vector<program::Equate> equates;
  /// EquateTable.getEquates(address): the equate of each reference there.
  std::map<program::Address, std::vector<std::size_t>> equates_at;
  std::map<program::Address, int> stack_depth_changes;  ///< CallDepthChangeInfo's
  /// What registers the program with each process, made by the first that needs it.
  mutable std::once_flag specs_once;
  mutable std::optional<Specs> specs;
  mutable std::optional<Error> specs_error;
  /// The self-test, by the first process: the catalog's options the installed decompiler
  /// doesn't know. They're left out of what's sent to it, and it's said once in the log.
  mutable std::once_flag probe_once;
  mutable std::set<std::string, std::less<>> rejected_options;
  mutable bool probed = false;  ///< the self-test has run
};

/// One decompiler process, registered for one program. `model` reads the program; it and the
/// profile must outlive this. Not thread-safe: each thread has its own.
class Decompiler final : public Queries {
 public:
  struct Options {
    std::filesystem::path binary;
    const Confinement* confinement = nullptr;  ///< outlives this, if any
    std::size_t max_output = 50 * 1024 * 1024;
    bool syntax_tree = true;
    std::vector<DecompileOption> options;
    bool hold_pcode = false;  ///< DecompilerPool::Options::hold_pcode
  };
  [[nodiscard]] static Result<std::shared_ptr<const DecompilerShared>> share(const listing::ListingModel& model);
  /// With no `shared`, it makes its own.
  [[nodiscard]] static Result<std::unique_ptr<Decompiler>> open(const listing::ListingModel& model, Options options,
                                                                std::shared_ptr<const DecompilerShared> shared = nullptr);
  ~Decompiler() override;

  /// A failed function isn't an error here: its status and message say why, and the next one
  /// starts a new process if this one died or was stopped.
  /// `setup`, if any, is used in place of the one it opened with, for this function and until
  /// another is asked for: the process is told, not replaced.
  [[nodiscard]] Result<Decompiled> decompile(const program::Function& function, std::chrono::milliseconds timeout, const DecompileSetup* setup = nullptr);
  /// Decompiles a function and writes down everything the decompiler asked for and was told,
  /// as Ghidra's Debug Function Decompilation does, for replaying without the program.
  [[nodiscard]] Result<std::string> debug_dump(const program::Function& function, std::chrono::milliseconds timeout);
  /// Ghidra's structureGraph (for the Nested Code layout): the decompiler collapses a graph,
  /// encode_structure_graph's, into its structure; the answer, packed, for decode_structure.
  /// Failing as decompile() does.
  [[nodiscard]] Result<Decompiled> structure_graph(std::string_view graph, std::chrono::milliseconds timeout);
  /// Stops what it's doing, from any thread: that decompile ends as Stopped.
  void stop();
  /// Takes in what the program's database changed by, in order, since it was opened or last
  /// followed, and what the program's decompilers share now. Its readers catch up; its process
  /// stays unless what registered the program with it changed, and is started again by the next
  /// decompile if so. Not while it decompiles, and only once the model holds the changes.
  [[nodiscard]] Result<void> follow(const std::vector<std::shared_ptr<const db::Changes>>& changes, std::shared_ptr<const DecompilerShared> shared);
  /// Whether its process is running now; the next decompile starts one if not.
  [[nodiscard]] bool alive();
  /// The processes it has started.
  [[nodiscard]] int starts() const { return starts_; }
  /// Told of each query, for tracing.
  void set_trace(std::function<void(std::string_view)> trace) { trace_ = std::move(trace); }

 private:
  Decompiler(const listing::ListingModel& model);
  /// A symbol of the function's scope, in LocalSymbolMap's order: where it lives, and from where.
  struct HighLocal {
    struct Entry {
      const program::Variable* variable = nullptr;
      std::optional<program::Address> first_use;
    };
    std::uint64_t key = 0;  ///< symbolMap's
    program::VarType type;
    std::vector<Entry> entries;
    bool type_lock = false, name_lock = false;
    int slot = -1;  ///< a parameter's
    /// An EquateSymbol: no variable, a constant named.
    struct Equate {
      std::string name;
      std::uint64_t value = 0, hash = 0;
      program::Address at;
    };
    std::optional<Equate> equate;
  };
  [[nodiscard]] Result<void> configure();
  /// After a stop, the process is gone, whether or not it was doing anything.
  void drop_stopped();
  [[nodiscard]] Result<void> apply(const DecompileSetup& setup);
  void encode_options(Encoder& e, const std::vector<DecompileOption>& list) const;
  void probe_options();
  [[nodiscard]] Result<void> read_volatile();
  [[nodiscard]] Result<void> open_injects();
  [[nodiscard]] Result<void> open_computed();
  [[nodiscard]] std::vector<HighLocal> local_symbols(const program::Function& f, bool default_names);
  void equates_of(const program::Function& f, std::uint64_t& next_id, std::vector<HighLocal>& out);
  void encode_equate(const HighLocal& local, Encoder& e);
  [[nodiscard]] int extra_pop_override(const program::Function& f, program::Address addr) const;
  [[nodiscard]] bool no_return_injection(const program::Function& f);
  [[nodiscard]] bool is_union_type(const program::VarType& type) const;
  void encode_function(const program::Function& f, program::Address addr, bool default_names, Encoder& result);
  void encode_high_function(const program::Function& f, program::Address entry, int size, bool default_names, int extrapop, Encoder& result);
  void encode_prototype(const program::Function& f, int extrapop, Encoder& result);
  void encode_overrides(const DecompilerShared::Overrides& overrides, Encoder& e);
  void encode_hole(const program::AddressSpace& space, std::uint64_t first, std::uint64_t last, int mutability, Encoder& result);
  [[nodiscard]] bool encode_data(const program::DefinedData* data, program::Address at, Encoder& result);
  void encode_label(const program::Symbol* symbol, program::Address at, Encoder& result);
  void encode_external(const program::Symbol* symbol, program::Address at, Encoder& result);
  /// The external reference of a pointer at `a`: what it refers to.
  [[nodiscard]] std::optional<program::Address> external_reference(program::Address a) const;
  [[nodiscard]] std::uint64_t namespace_for_result(std::int64_t space) const;
  [[nodiscard]] std::string symbol_name(const program::Symbol& symbol) const;
  [[nodiscard]] int mutability(program::Address a) const;
  [[nodiscard]] const program::InstructionReader::Stored* instruction_at(program::Address a) const;
  [[nodiscard]] bool under_instruction(program::Address a) const;
  [[nodiscard]] int fall_offset(const program::InstructionReader::Stored& s);
  void encode_instruction(program::Address a, const std::vector<lang::PcodeOpData>& ops, int fall, int param_shift, Encoder& result);

  void trace(std::string_view query) override {
    if (trace_) trace_(query);
  }
  [[nodiscard]] std::optional<std::vector<std::uint8_t>> bytes(program::Address a, int size) override;
  [[nodiscard]] Result<void> comments(program::Address a, int types, Encoder& result) override;
  [[nodiscard]] Result<void> pcode(program::Address a, Encoder& result) override;
  [[nodiscard]] int unstored_length(program::Address a) override;
  [[nodiscard]] Result<void> pcode_inject(std::string_view name, Inject kind, Decoder& params, Encoder& result) override;
  [[nodiscard]] Result<void> cpool_ref(const std::vector<std::uint64_t>& refs, Encoder& result) override;
  [[nodiscard]] Result<void> mapped_symbols(program::Address a, Encoder& result) override;
  [[nodiscard]] Result<void> external_ref(program::Address a, Encoder& result) override;
  [[nodiscard]] Result<void> namespace_path(std::uint64_t id, Encoder& result) override;
  [[nodiscard]] Result<bool> name_used(std::string_view name, std::uint64_t first, std::uint64_t last) override;
  [[nodiscard]] Result<void> register_by_name(std::string_view name, Encoder& result) override;
  [[nodiscard]] std::string register_name(program::Address a, int size) override;
  [[nodiscard]] Result<void> tracked_registers(program::Address a, Encoder& result) override;
  [[nodiscard]] std::string user_op_name(int index) override;
  [[nodiscard]] Result<void> data_type(std::string_view name, std::int64_t id, Encoder& result) override;
  [[nodiscard]] std::string code_label(program::Address a) override;
  [[nodiscard]] std::optional<StringData> string_data(program::Address a, int max_chars, std::string_view type_name, std::uint64_t type_id) override;

  const listing::ListingModel& model_;
  Ids ids_;
  Options options_;
  std::mutex process_mutex_;  ///< stop() against a new process
  std::atomic<bool> stopped_ = false;
  bool default_signature_ = false;  ///< of what's being decompiled (DecompileSetup)
  std::unique_ptr<Process> process_;
  std::string applied_;     ///< the fingerprint of the process's setup
  bool sends_tree_ = true;  ///< as a new process does
  bool sends_code_ = true, sends_jump_loads_ = false;
  std::string style_ = "decompile";
  std::unique_ptr<TypeEncoder> type_encoder_;
  std::unique_ptr<program::InstructionReader> instructions_;  ///< its own: readers aren't shared
  std::unique_ptr<program::PseudoDisassembler> pseudo_;
  std::unique_ptr<InjectLibrary> injects_;  ///< compiled when first asked for
  std::unique_ptr<ComputedPayloads> computed_;  ///< a language's own, read when first asked for
  std::function<void(std::string_view)> trace_;
  const program::Function* function_ = nullptr;  ///< being decompiled
  std::vector<program::Variable> locals_, params_;  ///< those local_symbols holds, of the last function
  program::AddressSet volatile_, not_volatile_;  ///< SleighLanguage.isVolatile: the first less the second
  std::shared_ptr<const DecompilerShared> shared_;
  std::optional<Specs> registered_;  ///< what the running process was registered with
  std::atomic<int> starts_ = 0;
};

}  // namespace geryon::decomp
