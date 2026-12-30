#pragma once

// SARIF results in a program: each result's locations as the program's addresses,
// as SarifUtils.locationToAddress finds them (an address in a space the log names, else a logical
// location: a function by name, Ghidra's "name@address" forms), and beyond Ghidra a source file's
// lines through the program's source map. No space is ever made for a name the program lacks
// (Ghidra makes an overlay space): such a location is unresolved, and says why. Nothing is applied.

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/sarif.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::analysis::sarif {

/// Where a location is, and how it was found.
struct Place {
  program::AddressSet addresses;  ///< empty: not in the program
  std::string by;                 ///< "address", "source" or "logical"
  std::string problem;            ///< why it isn't, where it isn't
};

/// A step of a code flow, placed.
struct Step {
  Place place;
  std::string message;
  int nesting = 0;
};

struct Placed {
  std::size_t run = 0, index = 0;  ///< the result's run, and its place in it
  std::vector<Place> locations;
  program::AddressSet addresses;  ///< every location's
  /// The first address a location has (the Address column's), and the function holding it.
  std::optional<program::Address> address;
  std::optional<program::Address> function;
  std::string function_name;
  /// Each code flow's thread flows, their steps placed.
  std::vector<std::vector<Step>> flows;
  /// Why no location is in the program, where none is.
  std::string problem;
};

struct Placement {
  std::vector<Placed> results;  ///< every result of every run, in order
  std::size_t placed = 0, unplaced = 0;
};

struct Options {
  /// A source file's lines through the source map, before a logical location (beyond Ghidra);
  /// off, a location is placed only as Ghidra places it.
  bool source_lines = true;
};

/// Places a log's results in a program.
[[nodiscard]] Placement place(const formats::sarif::Log& log, const listing::ListingModel& model, const Options& options = {});
/// One location of a run (a result's, a related one, a flow step's).
[[nodiscard]] Place place_location(const formats::sarif::Run& run, const formats::sarif::Location& location, const listing::ListingModel& model,
                                   const Options& options = {});

}  // namespace geryon::analysis::sarif
