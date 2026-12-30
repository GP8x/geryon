#pragma once

#include <cstdint>
#include <span>

#include "geryon/program/address.hh"

namespace geryon::program {
class Program;
}

namespace geryon::search::detail {

/// Reads initialized memory across the blocks it spans; false where any of it can't be read.
[[nodiscard]] bool read_memory(const program::Program& program, program::Address at, std::span<std::uint8_t> out);

}  // namespace geryon::search::detail
