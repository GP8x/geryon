#pragma once

#include <vector>

#include "geryon/loaders/loader.hh"

namespace geryon::loaders::detail {

/// One of each native loader, living as long as the program does.
[[nodiscard]] std::vector<const Loader*> make_loaders();

const Loader& binary_loader();
const Loader& intel_hex_loader();
const Loader& motorola_hex_loader();
const Loader& elf_loader();
const Loader& pe_loader();
const Loader& macho_loader();
const Loader& coff_loader();
const Loader& ms_coff_loader();
const Loader& def_loader();
const Loader& map_loader();
const Loader& dbg_loader();
const Loader& xml_loader();
const Loader& com_loader();
const Loader& mz_loader();
const Loader& ne_loader();
const Loader& debug_xml_loader();
const Loader& minidump_loader();

}  // namespace geryon::loaders::detail
