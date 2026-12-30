#pragma once

#include <memory>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/address.hh"

namespace geryon::decomp {

class InjectLibrary;

/// Raw p-code as a decompile sees it (the third raw variant): with the call fixups and callother
/// fixups the specs and the program ask for in place of the ops they stand in for.
class SeenPcode {
 public:
  /// `model` must outlive this.
  [[nodiscard]] static Result<std::unique_ptr<SeenPcode>> open(listing::ListingModel& model);
  ~SeenPcode();
  /// The instruction at `a`, whose ops are `ops`.
  [[nodiscard]] std::vector<lang::PcodeOpData> of(program::Address a, std::vector<lang::PcodeOpData> ops) const;

 private:
  explicit SeenPcode(listing::ListingModel& model);
  listing::ListingModel& model_;
  std::unique_ptr<InjectLibrary> injects_;
  std::vector<std::string> user_ops_;
};

}  // namespace geryon::decomp
