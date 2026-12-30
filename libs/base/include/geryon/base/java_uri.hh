#pragma once

// The part of java.net.URI that Ghidra's source files go through: a path made into a file URI
// and normalized, as SourceFile and SourceFileUtils.normalizeDwarfPath do it.

#include <string>
#include <string_view>

#include "geryon/base/error.hh"

namespace geryon::java_uri {

/// new URI("file", null, path, null).normalize().getPath(), of a UTF-8 path. The path is quoted
/// as the multi-argument constructors quote one and parsed again, so a leading "//" starts an
/// authority, which has to be a server's ([user@]host[:port]) and isn't part of the path; then its
/// "." segments, and each ".." with the segment before it, go. A failure is the
/// URISyntaxException's getMessage(), its index counted in UTF-16 units as Java's is.
[[nodiscard]] Result<std::string> normalized_file_path(std::string_view path);

/// URI's quote() of a path component: what isn't legal in one, as %XX of its UTF-8 bytes.
[[nodiscard]] std::string quote_path(std::string_view path);

}  // namespace geryon::java_uri
