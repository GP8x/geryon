// DumpPeShim: a dump's module marked up as the PE it is, where the dump maps it (the Dump File
// Loader's embedded executables).

#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

#include "geryon/loaders/loader.hh"

namespace geryon::loaders::pe {

/// ModuleToPeHelper's work for one module the user chose: `image` is the fragment's bytes from its
/// least address, `base`, on (ProgramInsertByteProvider). The fragment, named `module`, goes into
/// a module of that name as "<module>_pad", and the PE is marked up as DumpPeShim.load marks it
/// up, at `base`. False where it isn't a PE (no load spec: "Not a valid PE image"); what the load
/// throws stops it there, as queryModules ignores it.
bool mark_up_dump_module(const ByteProvider& image, std::uint64_t base, const std::string& module, std::int64_t dump_length, ProgramSink& sink,
                         const Language& language, const std::filesystem::path& install, const std::string& compiler_spec,
                         const std::string& program_name);

}  // namespace geryon::loaders::pe
