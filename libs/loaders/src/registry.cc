#include "registry.hh"

namespace geryon::loaders::detail {

std::vector<const Loader*> make_loaders() { return {&binary_loader(), &intel_hex_loader(), &motorola_hex_loader(), &elf_loader(), &pe_loader(), &macho_loader(), &coff_loader(),
                                                      &ms_coff_loader(),
                                                      &def_loader(), &map_loader(), &dbg_loader(), &xml_loader(), &com_loader(), &mz_loader(), &ne_loader(), &debug_xml_loader(), &minidump_loader()}; }

}  // namespace geryon::loaders::detail
