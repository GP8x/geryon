#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "geryon/analysis/manager.hh"
#include "geryon/program/address_set.hh"

namespace geryon::analysis {

/// AddressTable: a run of pointers in memory.
class AddressTable {
 public:
  static constexpr std::int64_t kBillionCases = 1024 * 1024 * 1024;
  static constexpr int kTooManyEntries = 1024 * 1024;
  static constexpr int kMinimumSafeAddress = 1024;

  /// getEntry: the table at `top`, if there's one. `check_existing` weighs what's in memory by now.
  [[nodiscard]] static std::optional<AddressTable> get_entry(Manager& manager, program::Address top, bool check_existing, int minimum_size, int alignment, int skip, std::int64_t minimum_address,
                                                             bool shifted_if_necessary, bool check_for_index, bool use_relocations);
  /// The same, reading only the listing: `relocation_ok`, when given, is isValidRelocationAddress.
  [[nodiscard]] static std::optional<AddressTable> get_entry(listing::ListingModel& model, program::Address top, bool check_existing, int minimum_size, int alignment, int skip,
                                                             std::int64_t minimum_address, bool shifted_if_necessary, bool check_for_index,
                                                             const std::function<bool(program::Address)>& relocation_ok);
  /// getThresholdRunOfValidPointers: how many in a row chance would give once in so many cases.
  [[nodiscard]] static int threshold_run(const program::Program& program, std::int64_t one_in);

  [[nodiscard]] program::Address top() const { return top_; }
  [[nodiscard]] int entries() const { return static_cast<int>(elements_.size()); }
  [[nodiscard]] const std::vector<program::Address>& elements() const { return elements_; }
  [[nodiscard]] int byte_length() const;
  [[nodiscard]] int byte_length(int start, int end, bool include_index) const;
  [[nodiscard]] std::optional<program::Address> top_index() const { return top_index_; }
  [[nodiscard]] int index_length() const { return index_length_; }
  [[nodiscard]] int pointer_size() const { return pointer_size_; }
  void set_negative(bool on) { negative_ = on; }

  /// makeTable: pointers over the entries from `start` to `end`.
  Result<bool> make_table(Manager& manager, int start, int end, bool create_index, bool auto_label);
  /// disassemble: each element, read with the context at `from`.
  Result<bool> disassemble(Manager& manager, program::Address from);
  /// isFunctionTable.
  [[nodiscard]] bool is_function_table(Manager& manager, int offset);
  /// getFunctionEntries.
  [[nodiscard]] std::vector<program::Address> function_entries(Manager& manager, int offset);
  /// newRemainingAddressTable.
  [[nodiscard]] std::optional<AddressTable> remaining(int start) const;

 private:
  AddressTable(program::Address top, std::vector<program::Address> elements, std::optional<program::Address> top_index, int index_length, int pointer_size, int skip, bool shifted);
  [[nodiscard]] bool contains(program::Address a) const;
  Result<void> create_index(Manager& manager);
  Result<void> set_labels(Manager& manager, program::Address at, int offset);

  program::Address top_;
  std::vector<program::Address> elements_;
  std::optional<program::Address> top_index_;
  int index_length_ = 0, pointer_size_ = 4, skip_ = 0;
  bool negative_ = false, shifted_ = false;
};

/// What's in the listing that's more than undefined, in a range (Listing.isUndefined).
[[nodiscard]] bool is_undefined(listing::ListingModel& model, program::Address first, program::Address last);
/// clearAllUndefined: clears undefined data from a range. False if something else is there.
[[nodiscard]] edit::TypeSpec pointer_type(const Manager& manager, int size, bool to_undefined);
[[nodiscard]] Result<bool> clear_all_undefined(Manager& manager, program::Address start, int length);
/// A pointer of `size` bytes at `at`, as data: to nothing in particular, or to undefined.
[[nodiscard]] Result<void> create_pointer(Manager& manager, program::Address at, int size, bool to_undefined = false);
/// A string at `at`, as CreateStringCmd makes it.
[[nodiscard]] Result<void> create_string(Manager& manager, program::Address at, int length, bool unicode);
/// Whether a reference could be to `target`, by the relocation table: relocatable programs have
/// pointers only where there are relocations (isValidRelocationAddress).
[[nodiscard]] bool valid_relocation_address(Manager& manager, program::Address target);

}  // namespace geryon::analysis
