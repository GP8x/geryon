#include "analyzers/analyzers.hh"
#include "geryon/analysis/manager.hh"

#include <algorithm>

namespace geryon::analysis {

std::vector<std::unique_ptr<Analyzer>> native_analyzers() {
  std::vector<std::unique_ptr<Analyzer>> out;
  add_entry_analyzers(out);
  add_no_return_analyzers(out);
  add_function_start_analyzers(out);
  add_constant_analyzers(out);
  add_processor_analyzers(out);
  add_reference_analyzers(out);
  add_stack_analyzers(out);
  add_string_analyzers(out);
  add_shared_return_analyzers(out);
  add_call_fixup_analyzers(out);
  add_decompiler_analyzers(out);
  add_windows_resource_analyzers(out);
  add_demangler_analyzers(out);
  add_media_analyzers(out);
  add_x86_function_analyzers(out);
  add_filler_analyzers(out);
  add_header_annotation_analyzers(out);
  add_device_tree_analyzers(out);
  add_dwarf_analyzers(out);
  add_source_language_analyzers(out);
  add_gcc_exception_analyzers(out);
  add_pdb_analyzers(out);
  add_rtti_analyzers(out);
  add_teb_analyzers(out);
  add_pe_exception_analyzers(out);
  add_ebpf_analyzers(out);
  add_macho_analyzers(out);
  add_apply_data_archives(out);
  add_mingw_relocation_analyzers(out);
  add_propagate_external_analyzers(out);
  add_variadic_analyzers(out);
  add_external_symbol_analyzers(out);
  add_aggressive_finder_analyzers(out);
  add_function_id_analyzers(out);
  add_golang_analyzers(out);
  add_objc_analyzers(out);
  add_rust_analyzers(out);
  add_jni_analyzers(out);
  add_class_recovery_analyzers(out);
  return out;
}

}  // namespace geryon::analysis

namespace geryon::analysis {

Result<std::map<std::string, bool>> enabled_by(const std::vector<std::string>& only, const std::vector<std::string>& disable) {
  std::map<std::string, bool> out;
  if (only.empty() && disable.empty()) return out;
  std::vector<std::string> names;
  for (const auto& analyzer : native_analyzers()) names.push_back(analyzer->name());
  for (const std::vector<std::string>* asked : {&only, &disable}) {
    for (const std::string& name : *asked) {
      if (std::ranges::find(names, name) == names.end()) return fail(Errc::InvalidArgument, "no analyzer is called \"" + name + "\"");
    }
  }
  if (!only.empty()) {
    for (const std::string& name : names) out[name] = std::ranges::find(only, name) != only.end();
  }
  for (const std::string& name : disable) out[name] = false;
  return out;
}

}  // namespace geryon::analysis
