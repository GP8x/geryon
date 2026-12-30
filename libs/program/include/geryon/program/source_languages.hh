#pragma once

// SourceLanguageService.find: the source languages the Rust, Swift and Objective-C modules'
// SourceLanguages find in a program, by its format, block names and contents.

#include <set>
#include <string>

#include "geryon/program/program.hh"

namespace geryon::program {

/// The SourceLanguageIDs found ("Rust", "Swift", "Objective-C"), in order.
[[nodiscard]] std::set<std::string> find_source_languages(const Program& program);

}  // namespace geryon::program
