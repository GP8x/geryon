#pragma once

#include <string>

#include "geryon/analysis/manager.hh"
#include "geryon/program/address.hh"

namespace geryon::analysis {

/// CreatePICSwitch (PicSwitchAnalyzer.addSwitch): the switch after the computed jump at `at`,
/// its cases referred to and disassembled. False with Ghidra's message in `error` where it can't.
[[nodiscard]] bool add_pic_switch(Manager& manager, program::Address at, std::string& error);

}  // namespace geryon::analysis
