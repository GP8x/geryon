// ElfRelocationContext, ElfGotRelocationContext and ElfRelocationHandler (with what
// AbstractElfRelocationHandler adds): how a processor's relocations are applied while loading.

#pragma once

#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#include "elf_builder.hh"

namespace geryon::loaders::elf {

/// Relocation.Status.
enum class RelocStatus : std::uint8_t { Unknown, Skipped, Unsupported, Failure, Partial, Applied, AppliedOther };

/// The relocation op's name for a status.
[[nodiscard]] std::string_view status_name(RelocStatus s);

/// RelocationResult.
struct RelocationResult {
  RelocStatus status = RelocStatus::Unknown;
  int length = 0;
  static RelocationResult failure() { return {RelocStatus::Failure, 0}; }
  static RelocationResult unsupported() { return {RelocStatus::Unsupported, 0}; }
  static RelocationResult skipped() { return {RelocStatus::Skipped, 0}; }
};

/// Where Java throws MemoryAccessException.
struct MemoryAccessError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

/// Where Java throws NotFoundException.
struct NotFoundError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

class RelocationHandler;

/// ElfRelocationContext.
class RelocationContext {
 public:
  RelocationContext(const RelocationHandler* handler, Builder& builder);
  virtual ~RelocationContext() = default;

  void start_table(const RelocationTable& table);
  virtual void end_table() { table_ = nullptr; }
  /// processRelocation: the symbol checked, then the handler's.
  RelocationResult process(const Relocation& r, const Addr& at);
  void mark_error(const Addr& at, int type, int symbol_index, const std::string& symbol_name, const std::string& message);
  [[nodiscard]] int relr_type() const;
  [[nodiscard]] bool has_handler() const { return handler_ != nullptr; }
  [[nodiscard]] const RelocationHandler* handler() const { return handler_; }
  /// The table being processed, if any.
  [[nodiscard]] const RelocationTable* table() const { return table_; }
  [[nodiscard]] std::int64_t image_base_adjustment() const { return b_.image_base_adjustment(); }
  [[nodiscard]] bool extract_addend() const { return !table_->addend; }
  [[nodiscard]] const Symbol* symbol(int index) const;
  [[nodiscard]] std::optional<std::string> symbol_name(int index) const;
  [[nodiscard]] std::optional<Addr> symbol_address(const Symbol* s) const;
  /// getSymbolValue: the word offset of where the symbol went, or 0.
  [[nodiscard]] virtual std::int64_t symbol_value(const Symbol* s);
  /// getGOTValue; NotFoundError without one.
  [[nodiscard]] virtual std::int64_t got_value();
  virtual void dispose();
  /// getRelocationAddress: base.addWrap(offset).
  [[nodiscard]] virtual Addr relocation_address(const Addr& base, std::int64_t offset) const;

  [[nodiscard]] Builder& builder() { return b_; }
  [[nodiscard]] const Header& elf() const { return b_.elf(); }
  [[nodiscard]] bool big_endian() const { return b_.elf().big_endian(); }

  // Memory, as Memory.getLong and setLong and their like: MemoryAccessError when they can't.
  [[nodiscard]] std::uint64_t read(const Addr& at, int size) const { return read(at, size, big_endian()); }
  [[nodiscard]] std::int64_t read_signed(const Addr& at, int size) const;
  void write(const Addr& at, std::uint64_t value, int size) { write(at, value, size, big_endian()); }
  /// In a byte order of the caller's: Memory.getInt(addr, bigEndian) and its like.
  [[nodiscard]] std::uint64_t read(const Addr& at, int size, bool big) const;
  void write(const Addr& at, std::uint64_t value, int size, bool big);
  /// The language's instructionEndian, for relocations of instruction fields.
  [[nodiscard]] bool big_endian_instructions() const { return b_.language().description().instruction_endian == "big"; }

 protected:
  /// processRelocation(relocation, elfSymbol, address): the handler's.
  virtual RelocationResult relocate(const Relocation& r, const Symbol& s, const Addr& at);

  const RelocationHandler* handler_;
  Builder& b_;
  const RelocationTable* table_ = nullptr;
  const SymbolTable* symbols_ = nullptr;
  Symbol null_symbol_;
};

/// ElfGotRelocationContext: a %got block made up for objects whose relocations need one.
class GotRelocationContext : public RelocationContext {
 public:
  using RelocationContext::RelocationContext;
  [[nodiscard]] std::int64_t symbol_value(const Symbol* s) override;
  [[nodiscard]] std::int64_t got_value() override;
  /// getGotEntryAddress: the GOT entry for the symbol's value, allocated the first time.
  [[nodiscard]] std::optional<Addr> got_entry_address(const Symbol& s);
  void dispose() override;

 protected:
  [[nodiscard]] virtual bool requires_got_entry(const Relocation& r) const = 0;

 private:
  [[nodiscard]] const Symbol* find_got_symbol() const;
  [[nodiscard]] int required_got_size();
  std::optional<Addr> allocate_got();
  std::optional<Addr> next_got_entry();
  void create_got();

  bool tried_ = false, entries_exhausted_ = false;
  std::optional<LoadRange> limits_;
  std::optional<Addr> got_, last_entry_, next_entry_;
  std::map<std::int64_t, std::optional<Addr>> got_map_;
  std::vector<std::int64_t> got_order_;  ///< gotMap's keys, as they came
  bool map_made_ = false;
};

/// ElfRelocationHandler and AbstractElfRelocationHandler.
class RelocationHandler {
 public:
  /// `handler` is the Java class, which names its relocation types in the profile.
  RelocationHandler(const compat::Profile& profile, std::string_view handler);
  virtual ~RelocationHandler() = default;

  [[nodiscard]] virtual bool can_relocate(const Header& elf) const = 0;
  [[nodiscard]] virtual int relr_type() const { return 0; }
  [[nodiscard]] virtual std::unique_ptr<RelocationContext> context(Builder& b) const;

  /// AbstractElfRelocationHandler.relocate: none for type 0, a mark for a type it doesn't know.
  RelocationResult relocate(RelocationContext& c, const Relocation& r, const Addr& at) const;

  /// What the typed relocate gets.
  struct Call {
    RelocationContext& context;
    const Relocation& relocation;
    int type;
    std::string_view type_name;
    const Addr& at;
    const Symbol& symbol;
    std::optional<Addr> symbol_address;
    std::int64_t symbol_value;
    std::string symbol_name;
  };
  [[nodiscard]] std::optional<std::string_view> type_name(int type) const;

  // Marks: bookmarks, and messages in the log.
  void mark_unhandled(Builder& b, const Call& c) const;
  void mark_warning(Builder& b, const Call& c, const std::string& message) const;
  void mark_error(Builder& b, const Call& c, const std::string& message) const;
  void mark_unsupported_copy(Builder& b, const Call& c) const;
  /// ElfRelocationHandler's markAsError and markAsWarning, by the type's number.
  void mark_error_default(Builder& b, const Addr& at, int type, const std::string& symbol_name, int symbol_index, const std::string& message) const;
  void mark_warning_default(Builder& b, const Addr& at, int type, const std::string& symbol_name, int symbol_index, const std::string& message) const;
  /// handleUnresolvedSymbol: marked, and true, if the symbol went nowhere.
  bool handle_unresolved_symbol(RelocationContext& c, const Relocation& r, const Addr& at) const;

  static void bookmark_no_handler(Builder& b, const Addr& at, int type, int symbol_index, const std::string& symbol_name);
  static void bookmark_unsupported_relr(Builder& b, const Addr& at, int symbol_index, const std::string& symbol_name);
  static void mark_error_static(Builder& b, const Addr& at, int type, int symbol_index, const std::string& symbol_name, const std::string& message);
  /// warnExternalOffsetRelocation.
  static void warn_external_offset(Builder& b, const Addr& at, const std::optional<Addr>& symbol_address, std::string symbol_name, std::int64_t adjustment);
  /// applyComponentOffsetPointer.
  static void apply_component_offset_pointer(Builder& b, const Addr& at, std::int64_t offset);
  static void markup(Builder& b, const std::string& main, const std::string& tail, const Addr& at, const std::string& detail, int symbol_index,
                     std::string symbol_name, const std::string& bookmark, bool log);
  static std::string default_detail(int type);

 protected:
  virtual RelocationResult relocate(const Call& c) const = 0;
  [[nodiscard]] std::string detail(const Call& c) const;

 private:
  std::map<int, std::string_view> types_;
};

/// ElfRelocationHandlerFactory.getHandler: the first of Ghidra's handlers, in its order, that can.
[[nodiscard]] const RelocationHandler* find_relocation_handler(const Header& elf);

}  // namespace geryon::loaders::elf
