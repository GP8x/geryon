#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace geryon::settings {
class Store;
}

namespace geryon::cli {

struct SearchArgs {
  std::string target;   ///< a project (.gpr), an item directory or a .gzf
  std::string program;  ///< with a project: the program's path in it
  std::string mode;     ///< bytes, text, instructions, similar, scalars, references, tables, strings
  std::string query;
  std::size_t max = 5000;
  std::string regions = "loaded";
  std::vector<std::string> within;  ///< FIRST..LAST ranges, or single addresses
  std::string output;
  // Bytes
  std::string format = "hex";
  int size = 4;
  bool is_unsigned = false;
  std::string endian;
  std::string charset = "US-ASCII";
  bool case_sensitive = false;
  bool escapes = false;
  std::uint64_t align = 0;
  std::vector<std::string> code_units;  ///< instructions, defined, undefined
  // Text
  std::string match = "glob";
  bool whole_word = false;
  bool displayed = false;
  std::vector<std::string> fields;
  // Instructions and Find Similar Code
  int gap = 8;
  std::vector<std::string> mask;  ///< operands, scalars, addresses, data
  bool instructions_only = false;
  bool pattern_only = false;
  // Assembly with wildcards
  std::string at;
  bool code_only = false;
  // Scalars, References to, Address tables
  bool no_instructions = false, no_data = false, include_referenced = false;
  bool image_relative = false, no_pointers = false;
  int min_length = 0, skip = 0;  ///< min_length 0: the mode's own (3 entries, 5 characters)
  // Strings
  bool no_null = false, pascal = false, no_ascii = false, defined = false, words_only = false;
  std::vector<std::string> charsets;
  std::string word_model;
  // Encoded Strings' options, for the charsets
  bool no_align_start = false, no_break_on_ref = false, keep_codec_errors = false, keep_control = false;
  bool no_latin = false, no_common = false, no_other_scripts = false, require_valid = false;
  std::string required_script;
};

/// `geryon-cli search`: the Search panel's modes over a program, a JSON line a match.
[[nodiscard]] int run_search(const settings::Store& store, const SearchArgs& args);

}  // namespace geryon::cli
