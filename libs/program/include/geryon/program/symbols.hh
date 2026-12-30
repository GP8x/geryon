#pragma once

#include <cstdint>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/db/schema.hh"
#include "geryon/program/address.hh"
#include "geryon/program/provenance.hh"
#include "geryon/program/provenance_records.hh"

namespace geryon::program {

class Program;

/// An optional text in a pointer's room, for what few symbols have (an external's names, a
/// library's path, a comment): std::optional<std::string> took forty bytes on every symbol of
/// hundreds of thousands. It reads as the optional did.
class RareText {
 public:
  RareText() = default;
  RareText(std::nullopt_t) {}
  RareText(std::string text) : text_(std::make_unique<std::string>(std::move(text))) {}
  RareText(const std::optional<std::string>& text) : text_(text ? std::make_unique<std::string>(*text) : nullptr) {}
  RareText(const RareText& other) : text_(other.text_ ? std::make_unique<std::string>(*other.text_) : nullptr) {}
  RareText(RareText&&) noexcept = default;
  RareText& operator=(const RareText& other) {
    if (this != &other) text_ = other.text_ ? std::make_unique<std::string>(*other.text_) : nullptr;
    return *this;
  }
  RareText& operator=(RareText&&) noexcept = default;
  ~RareText() = default;

  [[nodiscard]] bool has_value() const { return text_ != nullptr; }
  explicit operator bool() const { return has_value(); }
  [[nodiscard]] const std::string& operator*() const { return *text_; }
  [[nodiscard]] const std::string* operator->() const { return text_.get(); }
  [[nodiscard]] const std::string& value() const { return *text_; }
  [[nodiscard]] std::string value_or(std::string other) const { return text_ ? *text_ : std::move(other); }
  void reset() { text_.reset(); }
  operator std::optional<std::string>() const { return text_ ? std::optional<std::string>(*text_) : std::nullopt; }
  friend bool operator==(const RareText& a, const RareText& b) {
    return a.has_value() == b.has_value() && (!a.has_value() || *a == *b);
  }
  friend bool operator==(const RareText& a, const std::optional<std::string>& b) {
    return a.has_value() == b.has_value() && (!a.has_value() || *a == *b);
  }
  /// As an optional compares with a value: there, and equal.
  friend bool operator==(const RareText& a, const std::string& b) { return a.has_value() && *a == b; }
  friend bool operator==(const RareText& a, const char* b) { return a.has_value() && *a == b; }

 private:
  std::unique_ptr<std::string> text_;
};

/// A stored symbol ("Symbols" table, V5): labels, functions, namespaces, classes,
/// libraries, parameters, locals and global register variables.
struct Symbol {
  std::int64_t id = 0;
  std::string stored_name;
  Address address;  ///< invalid for namespaces, classes and libraries
  std::int64_t parent = 0;  ///< namespace symbol id; 0 is the global namespace
  int type = 0;             ///< SymbolType id
  int source = 0;           ///< SourceType storage id
  bool pinned = false;
  bool primary_stored = false;  ///< the Primary column is set
  std::optional<std::int64_t> data_type;
  std::optional<std::int32_t> variable_offset;
  RareText ext_original_name;
  RareText ext_program_address;
  RareText comment;
  RareText library_path;
  std::optional<int> library_ordinal;  ///< a library's place in the search order, as stored
};

/// The program's symbols with Ghidra's derived names: a default-named function is
/// "FUN_<address>" or, for a thunk, the thunked function's name (with "thunk_" when that
/// function is itself default-named and not a thunk), in the thunked function's namespace.
class SymbolTable {
 public:
  [[nodiscard]] static Result<SymbolTable> load(const Program& program);

  /// By id. Symbols stay where they are as others come and go, so pointers to them hold.
  [[nodiscard]] const std::list<Symbol>& all() const { return symbols_; }
  [[nodiscard]] const Symbol* find(std::int64_t id) const;
  /// A record of the Symbols table changed: `after` is what it now holds, none if it's gone. A
  /// symbol that stays keeps its object, so what points at it sees the change.
  void apply(std::int64_t id, const db::Record* after);
  [[nodiscard]] std::optional<std::int64_t> thunked(std::int64_t function_id) const;
  /// The thunks that say they go on to a symbol, whether or not it's a function today.
  [[nodiscard]] const std::vector<std::int64_t>* thunks_to(std::int64_t target) const;

  [[nodiscard]] std::string name(const Symbol& s) const;
  /// getName(true): "ns::…::name"; the global namespace is left out.
  [[nodiscard]] std::string path(const Symbol& s) const;
  [[nodiscard]] bool primary(const Symbol& s) const;
  [[nodiscard]] bool external(const Symbol& s) const;
  /// SymbolType.toString(): "Label", "Function" …
  [[nodiscard]] std::string type_name(const Symbol& s) const;
  /// SourceType name: "DEFAULT", "IMPORTED" …
  [[nodiscard]] std::string source_name(int source) const;
  /// Where a name comes from. A default thunk's is its target's, whose name it has.
  [[nodiscard]] Provenance provenance(const Symbol& s) const;
  /// What views show: the name, less a guess's `?` while show_guesses is on. name() stays what's
  /// stored, which is what the decompiler is given and what's compared with Ghidra.
  [[nodiscard]] std::string shown_name(const Symbol& s) const;
  [[nodiscard]] std::string shown_path(const Symbol& s) const;
  void set_show_guesses(bool on) { show_guesses_ = on; }
  /// Names ending in `?` that aren't guesses, by symbol id (the sidecar's notes). A note
  /// counts only while the symbol still has exactly that name.
  void set_plain_names(std::map<std::int64_t, std::string> names);
  /// The program's provenance records, which outlive the table: a name's record says
  /// it's AI's, reviewed or not, while the name is as it was applied; and a plain-name note there
  /// counts as one given by set_plain_names does.
  void set_records(const ProvenanceRecords* records);
  /// The records changed.
  void records_changed() { marked_stale_ = true; }
  /// Where a symbol's records are kept: its address, or a variable's function's entry, since a
  /// property map is keyed by memory addresses.
  [[nodiscard]] Address record_address(const Symbol& s) const;
  /// A Thunk Functions record changed.
  void set_thunked(std::int64_t function_id, std::optional<std::int64_t> target);
  /// The symbols that views mark.
  [[nodiscard]] const std::vector<const Symbol*>& marked_symbols() const;
  /// A marked symbol by its stored name, for what only has the name (a decompiler token).
  [[nodiscard]] const Symbol* marked_named(const std::string& name) const;
  /// getParentNamespace's id: a default thunk lives in its thunked function's namespace.
  [[nodiscard]] std::int64_t parent_namespace(const Symbol& s) const { return effective_parent(s, 0); }

  int label_type = 0, library_type = 1, namespace_type = 3, class_type = 4, function_type = 5;
  int parameter_type = 6, local_type = 7;
  int default_source = 2, analysis_source = 1, imported_source = 3, user_source = 1, ai_source = 4;

 private:
  [[nodiscard]] std::int64_t effective_parent(const Symbol& s, int depth) const;
  [[nodiscard]] std::string name(const Symbol& s, int depth) const;
  [[nodiscard]] std::string path(const Symbol& s, int depth) const;

  const Program* program_ = nullptr;
  std::list<Symbol> symbols_;
  std::map<std::int64_t, std::list<Symbol>::iterator> by_id_;
  std::map<std::int64_t, std::int64_t> thunks_;
  std::map<std::int64_t, std::vector<std::int64_t>> thunks_to_;  // by target
  std::map<std::int64_t, std::string> plain_names_;
  const ProvenanceRecords* records_ = nullptr;
  bool show_guesses_ = false;
  mutable std::vector<const Symbol*> marked_;  // both built on first use after a change
  mutable std::unordered_map<std::string, const Symbol*> marked_names_;
  mutable bool marked_stale_ = true;
};

/// SymbolUtilities.getDefaultFunctionName.
[[nodiscard]] std::string default_function_name(const Program& program, Address address);

/// Address.toString() as Ghidra shows addresses: the space name for non-RAM and overlay
/// spaces ("name:" / "name::"), hex padded to 8 digits (fewer for small spaces), word
/// offsets with a ".n" remainder in word-addressed spaces, "Stack[-0x10]" on the stack.
/// Segmented (x86 real mode) addresses print as "ssss:oooo", normalized to `segment` (the
/// containing block's) when the offset fits, else to Ghidra's default segment.
/// With `show_space` false, the space name is left out (Address.toString(false)).
[[nodiscard]] std::string ghidra_address_string(const Address& a, std::optional<std::uint32_t> segment = {},
                                              bool show_space = true);

}  // namespace geryon::program
