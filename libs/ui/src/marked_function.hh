#pragma once

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"

namespace geryon::ui {

/// Whether a function is only a mark so far: a loader makes one wherever a symbol says there's a
/// function, over bytes nothing has disassembled. Until then there's nothing to say of it.
inline bool only_marked(const listing::ListingModel& model, const program::Function& function) {
  return model.program().option("Program Information", "Analyzed") != "true" && !model.is_instruction(function.entry);
}

}  // namespace geryon::ui
