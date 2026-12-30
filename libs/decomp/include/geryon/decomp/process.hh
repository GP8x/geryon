#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/decomp/marshal.hh"

namespace geryon {
class Confinement;
}

namespace geryon::decomp {

/// A string the decompiler wants as raw data (getStringData): its bytes and whether it was cut.
struct StringData {
  std::vector<std::uint8_t> bytes;
  bool truncated = false;
};

/// What the decompiler asks the host during a command (DecompileCallback). Results go to
/// `result`, which stays empty for "nothing there". Errors go back to the decompiler as
/// exceptions, as Ghidra's do.
class Queries {
 public:
  virtual ~Queries() = default;
  /// Told of each query, for tracing.
  virtual void trace(std::string_view /*query*/) {}

  [[nodiscard]] virtual std::optional<std::vector<std::uint8_t>> bytes(program::Address a, int size) = 0;
  [[nodiscard]] virtual Result<void> comments(program::Address a, int types, Encoder& result) = 0;
  [[nodiscard]] virtual Result<void> pcode(program::Address a, Encoder& result) = 0;
  /// How many bytes pcode() read at `a`, where no instruction is stored.
  [[nodiscard]] virtual int unstored_length(program::Address /*a*/) { return 0; }
  /// A p-code injection by kind (Ghidra's InjectPayload types), its context next in `params`.
  enum class Inject { CallFixup, CallOtherFixup, CallMechanism, Executable };
  [[nodiscard]] virtual Result<void> pcode_inject(std::string_view name, Inject kind, Decoder& params, Encoder& result) = 0;
  [[nodiscard]] virtual Result<void> cpool_ref(const std::vector<std::uint64_t>& refs, Encoder& result) = 0;
  [[nodiscard]] virtual Result<void> mapped_symbols(program::Address a, Encoder& result) = 0;
  [[nodiscard]] virtual Result<void> external_ref(program::Address a, Encoder& result) = 0;
  [[nodiscard]] virtual Result<void> namespace_path(std::uint64_t id, Encoder& result) = 0;
  [[nodiscard]] virtual Result<bool> name_used(std::string_view name, std::uint64_t first, std::uint64_t last) = 0;
  [[nodiscard]] virtual Result<void> register_by_name(std::string_view name, Encoder& result) = 0;
  [[nodiscard]] virtual std::string register_name(program::Address a, int size) = 0;
  [[nodiscard]] virtual Result<void> tracked_registers(program::Address a, Encoder& result) = 0;
  [[nodiscard]] virtual std::string user_op_name(int index) = 0;
  [[nodiscard]] virtual Result<void> data_type(std::string_view name, std::int64_t id, Encoder& result) = 0;
  [[nodiscard]] virtual std::string code_label(program::Address a) = 0;
  [[nodiscard]] virtual std::optional<StringData> string_data(program::Address a, int max_chars, std::string_view type_name, std::uint64_t type_id) = 0;
};

/// Ghidra's `decompile` process, one command at a time (DecompileProcess). It talks in
/// bursts over its stdin and stdout, and while a command runs it asks `Queries` for what it
/// needs. If it dies or times out it's gone; make another.
class Process {
 public:
  /// Starts `binary`, in `confinement` if there is one. `ids` and `spaces` must outlive it.
  [[nodiscard]] static Result<std::unique_ptr<Process>> start(const std::filesystem::path& binary, const Ids& ids,
                                                              const program::AddressFactory& spaces, const Confinement* confinement = nullptr);
  ~Process();
  Process(const Process&) = delete;
  Process& operator=(const Process&) = delete;

  void set_queries(Queries* queries) { queries_ = queries; }
  [[nodiscard]] bool alive() const { return pid_ > 0; }
  /// Kills it, from any thread: what's running here finds it dead.
  void interrupt();

  /// registerProgram: the four specs, giving the architecture id later commands name.
  [[nodiscard]] Result<void> register_program(std::string_view pspec, std::string_view cspec, std::string_view tspec,
                                              std::string_view core_types);
  /// A command of the registered program, with its parameters, up to `timeout`; its output
  /// (from the decompiler's own error stream too: see last_error()). Zero: no limit.
  [[nodiscard]] Result<std::string> command(std::string_view name, const std::vector<std::string_view>& params,
                                            std::chrono::milliseconds timeout = {});
  /// The message the last command ended with, if any (DecompileCallback.setErrorMessage).
  [[nodiscard]] const std::string& last_error() const { return last_error_; }
  /// How much output a command may give.
  void set_max_output(std::size_t bytes) { max_output_ = bytes; }

 private:
  Process() = default;
  [[nodiscard]] Result<std::uint8_t> read_byte();
  [[nodiscard]] Result<int> read_to_burst();
  /// Reads data up to the next burst, giving its type.
  [[nodiscard]] Result<int> read_to_buffer(std::string& into, std::size_t limit);
  [[nodiscard]] Result<std::string> read_param();
  [[nodiscard]] Result<void> read_exception();
  [[nodiscard]] Result<std::string> read_response();
  [[nodiscard]] Result<void> answer();
  [[nodiscard]] Result<void> dispatch(Decoder& params, int command);
  void write(std::string_view bytes);
  void write_string(std::string_view text);
  void write_answer(const Encoder& result, bool always = false);
  void write_text_answer(std::string_view text);
  [[nodiscard]] Result<void> flush();
  void kill_now();
  [[nodiscard]] Error died(std::string_view during);

  const Ids* ids_ = nullptr;
  const program::AddressFactory* spaces_ = nullptr;
  Queries* queries_ = nullptr;
  std::atomic<int> pid_ = -1;
  int in_ = -1, out_ = -1;
  std::string arch_id_;
  std::string pending_;                 ///< what's waiting to be written
  std::vector<char> read_buffer_ = std::vector<char>(1 << 16);
  std::size_t read_at_ = 0, read_end_ = 0;
  std::chrono::steady_clock::time_point deadline_{};
  bool timed_out_ = false;
  std::size_t max_output_ = std::size_t{50} << 20;
  std::string last_error_;
  std::unique_ptr<Encoder> result_;
};

}  // namespace geryon::decomp
