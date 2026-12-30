#pragma once

// The XML Input Format's section managers, each reading its section from its start to
// its end as Ghidra's *XmlMgr.read does.

#include "program_xml.hh"

namespace geryon::loaders::xml {

/// SymbolPathParser.parse: a "::" path's parts ("Pathname cannot be empty!" for a blank one).
[[nodiscard]] std::vector<std::string> symbol_path(const std::string& path);

void read_data_types(Context& ctx);
void read_memory_map(Context& ctx);
void read_register_values(Context& ctx);
void read_code(Context& ctx);
void read_defined_data(Context& ctx);
void read_equates(Context& ctx);
void read_comments(Context& ctx);
void read_properties(Context& ctx);
void read_bookmarks(Context& ctx);
void read_program_trees(Context& ctx);
void read_entry_points(Context& ctx);
void read_relocations(Context& ctx);
/// SymbolTableXmlMgr.read; true if its symbols need the second pass.
bool read_symbols(Context& ctx);
void read_symbols_pass2(Context& ctx);
void read_functions(Context& ctx);
void read_markup(Context& ctx);
void read_external_libraries(Context& ctx);

}  // namespace geryon::loaders::xml
