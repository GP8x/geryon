#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/changeset/schema.hh"
#include "geryon/changeset/value.hh"

namespace geryon::program {
class Program;
struct Address;
}  // namespace geryon::program

namespace geryon::changeset {

/// Whose change it is, as Ghidra's SourceType has it. Ai is SourceType.AI, where the
/// program's Ghidra has it.
enum class Source : std::uint8_t { User, Analysis, Imported, Ai };

[[nodiscard]] std::string_view source_name(Source s);

/// One of the editor's ops, with what it needs.
struct Item {
  std::string op;
  Value::Object fields;           ///< the op's own, in the order they came
  std::optional<std::int64_t> n;  ///< the caller's number for it, given back in reports
  Source source = Source::User;
  Value::Object expect;           ///< what it expects to find before it's applied
  std::string rationale;
  std::optional<double> confidence;

  [[nodiscard]] const Value* get(std::string_view name) const { return find_member(fields, name); }
  [[nodiscard]] bool has(std::string_view name) const { return get(name) != nullptr; }
  /// A field as the op table says it is. Missing or the wrong kind is an error naming it, which
  /// validate() has already ruled out for whatever's required.
  [[nodiscard]] Result<std::string> text(std::string_view name) const;
  [[nodiscard]] Result<std::int64_t> integer(std::string_view name) const;
  [[nodiscard]] Result<std::uint64_t> unsigned_integer(std::string_view name) const;
  [[nodiscard]] Result<bool> flag(std::string_view name) const;
  [[nodiscard]] Result<Value::Bytes> bytes(std::string_view name) const;
  /// Optional fields: the fallback when it isn't there.
  [[nodiscard]] std::string text_or(std::string_view name, std::string fallback) const;
  [[nodiscard]] bool flag_or(std::string_view name, bool fallback) const;

  bool operator==(const Item& other) const = default;
};

/// An ordered list of items, applied as one step of undo unless the caller says otherwise.
struct ChangeSet {
  std::string label;   ///< the step's name
  std::string origin;  ///< what made it: "worker test-echo", "script rename.py"
  std::vector<Item> items;

  bool operator==(const ChangeSet& other) const = default;
};

// --- JSON: for people, scripts, AI and MCP --------------------------------------------------

/// A document, {"changeset": 1, "label", "origin", "items": [...]}, or JSON Lines of items.
[[nodiscard]] Result<ChangeSet> from_json(std::string_view text);
[[nodiscard]] Result<Item> item_from_json(std::string_view text);
[[nodiscard]] std::string to_json(const ChangeSet& changes, bool pretty = false);
[[nodiscard]] std::string to_json_lines(const ChangeSet& changes);
[[nodiscard]] std::string item_to_json(const Item& item);

// --- Binary: for workers, whose output runs to millions of items ----------------------------

/// A self-describing encoding: a table of the keys used, then each item. It holds whatever the
/// model can, so a new op needs nothing here.
[[nodiscard]] std::vector<std::uint8_t> encode(const ChangeSet& changes);
/// Hostile input is expected: anything malformed is an error, never a crash.
[[nodiscard]] Result<ChangeSet> decode(std::span<const std::uint8_t> data);
/// Whether the bytes begin as an encoded ChangeSet does.
[[nodiscard]] bool is_encoded(std::span<const std::uint8_t> data);

// --- Checks -----------------------------------------------------------------------------------

/// That an item fits its op: known op, the fields it needs of the kinds it needs, nothing it
/// doesn't know. With a program, addresses have to be in its spaces too.
[[nodiscard]] Result<void> validate(const Item& item, const program::Program* program = nullptr, bool history = false);
/// The same for each item; the error names the first that doesn't.
[[nodiscard]] Result<void> validate(const ChangeSet& changes, const program::Program* program = nullptr, bool history = false);
/// "space:hex", or bare hex in the default space.
[[nodiscard]] Result<program::Address> parse_address(const program::Program& program, std::string_view text);
/// Which item, by its number if it has one.
[[nodiscard]] std::string item_label(const Item& item, std::size_t index);

}  // namespace geryon::changeset
