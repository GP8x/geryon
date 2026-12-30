#pragma once

#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct DemangleArgs {
  std::vector<std::string> names;
  std::string file;
  bool json = false;
  int microsoft_bits = 0;  ///< as Demangler Microsoft does, for an address space this size
  bool as_function = false;
  std::string rust_format;   ///< Demangler Rust's, in this format (AUTO, LEGACY or V0)
  bool rust_all = false;     ///< with rust_format: the names it wouldn't take as known patterns too
};

/// Demangles names as the Demangler GNU analyzer does, or Demangler Microsoft or Demangler Rust.
int run_demangle(const settings::Store& store, const DemangleArgs& args);

}  // namespace geryon::cli
