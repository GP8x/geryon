#pragma once

#include <span>
#include <string>
#include <vector>

#include "geryon/lang/sleigh.hh"
#include "geryon/listing/layout.hh"

namespace geryon::program {
class Program;
}

namespace geryon::listing {

/// Ghidra's p-code formatter (AttributedStringPcodeFormatter, as its PCode field shows an
/// instruction's ops): a line per op ("RSP = INT_SUB RSP, 8:8"), branches within the
/// instruction to "<n>" labels on lines of their own (the ops then indented), LOAD and STORE
/// as "ram(RSP)", user ops by name. Raw shows each varnode as "(space, 0xoffset, size)".
/// At most `max_lines` lines (0: all).
[[nodiscard]] std::vector<Element> format_pcode(const program::Program& program, std::span<const lang::PcodeOpData> ops,
                                                const std::vector<std::string>& user_ops, bool raw, int max_lines);

}  // namespace geryon::listing
