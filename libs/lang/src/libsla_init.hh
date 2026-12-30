#pragma once

#include <iosfwd>
#include <string>

#include "xml.hh"

namespace geryon::lang::detail {

/// libsla keeps global attribute/element id tables that must be initialized once per
/// process before any XML or .sla decoding. Safe to call from any thread, any number of times.
void ensure_libsla_initialized();

/// DocumentStorage's readers, one at a time: Ghidra's XML parser keeps its state in globals.
ghidra::Document* parse_document(ghidra::DocumentStorage& store, std::istream& in);
ghidra::Document* open_document(ghidra::DocumentStorage& store, const std::string& file);

}  // namespace geryon::lang::detail
