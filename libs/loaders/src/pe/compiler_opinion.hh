#pragma once

// PeLoader.CompilerOpinion: the compiler a PE's headers suggest. The headers' reader is
// libs/formats'; its names are this namespace's too.

#include <string>

#include "geryon/formats/pe/pe_header.hh"

namespace geryon::loaders::pe {

using namespace formats::pe;  // NOLINT(google-build-using-namespace): the headers' reader, libs/formats'

/// PeLoader.CompilerOpinion.CompilerEnum.
struct Compiler {
  std::string label, family;
};
[[nodiscard]] Compiler compiler_opinion(const PortableExecutable& pe);

}  // namespace geryon::loaders::pe
