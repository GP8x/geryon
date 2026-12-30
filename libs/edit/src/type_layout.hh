#pragma once

// The packer moved to the program library, which the read-only model computes alignments with
// too (CompositeAlignmentHelper, AlignedStructurePacker); the editor's code names it as before.
#include "geryon/program/type_layout.hh"

namespace geryon::edit::detail {
using namespace geryon::program::layout;  // NOLINT(google-build-using-namespace)
}  // namespace geryon::edit::detail
