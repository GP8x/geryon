#pragma once

#include <cstdio>

#include "geryon/project/project.hh"

namespace geryon::project {

/// Writes a project as JSON lines, the format shared with the Java oracle
/// (tools/oracle/project/README.md): the raw file systems (idata, versioned, user) and the
/// project tree. Returns the number of "error" lines written.
int dump_jsonl(const Project& project, std::FILE* out);

}  // namespace geryon::project
