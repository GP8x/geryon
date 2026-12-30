#pragma once
// Where the files of the tree are that tests read.

#include <string>

namespace geryon::test {

std::string tests_dir();        ///< tests/
std::string example_scripts();  ///< examples/scripts/

}  // namespace geryon::test
