#pragma once

// Overlay layers: what's drawn over every view of a program that shows addresses (the
// listing, the decompiler, the overview bar, the function table and the graphs), the same way in
// each and in the same order. A layer is an address set (search hits, bookmarks, coverage …) or
// values, over address ranges and per function (a heat map's). Qt-free: the views turn a mark's
// layer and strength into its theme token's color.

#include <cstdint>
#include <list>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"

namespace geryon::program {
struct Function;
}

namespace geryon::analysis::overlays {

/// One layer.
struct Layer {
  std::string id;     ///< "coverage", "search" … or a script's own
  std::string name;   ///< as the Overlays panel shows it
  std::string token;  ///< the theme token of its color
  int order = 0;      ///< drawn from the lowest up: the highest is on top
  bool on = true;
  bool column = false;  ///< worth a column of the function table, of its function values
  std::string column_name;  ///< the column's title, when it's shorter than the name
  std::string unit;     ///< what the column's numbers are: "%", or none for counts
  bool log_scale = false;  ///< strength grows with the value's logarithm (counts with a long tail)
  /// An address set layer's addresses.
  program::AddressSet addresses;
  /// A value layer's values: over address ranges (first, then last and value; ranges that don't
  /// overlap) and per function, by its entry.
  std::map<program::Address, std::pair<program::Address, double>> values;
  std::map<program::Address, double> function_values;
  /// The value of full strength; 0 for the largest the layer has.
  double max_value = 0;
  /// What changes as its content does (Stack::touched, Stack::put): what's worked out from it
  /// can be kept until it does.
  std::uint64_t revision = 0;

  [[nodiscard]] bool has_values() const { return !values.empty() || !function_values.empty(); }
  [[nodiscard]] bool empty() const { return addresses.empty() && !has_values(); }
  /// The largest value, what strength is reckoned from when max_value is 0.
  [[nodiscard]] double scale() const;
  /// How strong a value is, 0 to 1: its share of the scale (of the logarithms for log_scale).
  [[nodiscard]] double strength_of(double value) const;
  /// How strongly the layer marks [first, last]: 0 not at all; else up to 1, 1 for an address
  /// set's address, a value's strength (the strongest of the values there).
  [[nodiscard]] double strength(program::Address first, program::Address last) const;
  /// How strongly it marks a function: its function value's strength, else the strongest mark
  /// over its body.
  [[nodiscard]] double function_strength(const program::Function& f) const;
  /// The value at an address, if a range has it.
  [[nodiscard]] std::optional<double> value_at(program::Address a) const;

 private:
  mutable std::optional<double> scale_;  ///< what scale() found, until the values change
  friend class Stack;
};

/// A program's layers, in drawing order by their `order`.
class Stack {
 public:
  /// Adds a layer, or replaces the one with its id. References to layers stay good until that
  /// layer is removed.
  Layer& put(Layer layer);
  bool remove(std::string_view id);
  [[nodiscard]] Layer* find(std::string_view id);
  [[nodiscard]] const Layer* find(std::string_view id) const;
  /// Says a layer's content changed, so what's reckoned from its values is reckoned again.
  void touched(Layer& layer);
  /// The layers from the bottom up: by order, then as they were added; those off too with `all`.
  [[nodiscard]] std::vector<const Layer*> ordered(bool all = false) const;
  /// What a layer that's on marks.
  struct Mark {
    const Layer* layer = nullptr;
    double strength = 0;
  };
  /// The marks over [first, last], from the bottom up; `skip` leaves layers out by id.
  [[nodiscard]] std::vector<Mark> marks(program::Address first, program::Address last, const std::vector<std::string>& skip = {}) const;
  /// The marks on a function (what stands for one: a call graph's vertex, a table's row).
  [[nodiscard]] std::vector<Mark> function_marks(const program::Function& f, const std::vector<std::string>& skip = {}) const;
  /// Moves a layer `by` places in the drawing order (up: positive), the orders numbered again
  /// 10 apart, as Ghidra's tool options space them. False if it can't move.
  bool move(std::string_view id, int by);
  /// What changes as anything does: for views to know they're out of date.
  [[nodiscard]] std::uint64_t generation() const { return generation_; }
  void bump() { ++generation_; }

 private:
  std::list<Layer> layers_;
  std::uint64_t generation_ = 1;
};

}  // namespace geryon::analysis::overlays
