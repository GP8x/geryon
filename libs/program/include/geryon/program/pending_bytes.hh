#pragma once

#include <cstddef>
#include <map>
#include <span>
#include <vector>

#include "geryon/program/address.hh"

namespace geryon::program {

/// Bytes a step of undo has written that the program doesn't show until the step ends: kept as
/// runs, so that what reads memory during the step (the disassembler, a patch's previous bytes)
/// sees them.
class PendingBytes {
 public:
  /// Later writes win where they overlap earlier ones.
  void write(Address at, std::span<const std::byte> bytes);
  /// Puts what's pending over `window`, which holds the bytes read from `at` on.
  void overlay(Address at, std::span<std::byte> window) const;
  [[nodiscard]] bool empty() const { return runs_.empty(); }
  void clear() { runs_.clear(); }
  [[nodiscard]] const std::map<Address, std::vector<std::byte>>& runs() const { return runs_; }

 private:
  std::map<Address, std::vector<std::byte>> runs_;
};

}  // namespace geryon::program
