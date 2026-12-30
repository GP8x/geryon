#pragma once

// Ghidra's CParser in its compatible mode: the generated parser's productions ported in
// its shape, the types it makes built through edit's TypeMaker into the archive being parsed into.

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/cparse/monitor.hh"

namespace geryon::edit {
class TypeMaker;
}

namespace geryon::cparse {

struct DefineEquate;

/// What CParser.parse(InputStream) left: whether it succeeded (didParseSucceed), its messages
/// (getParseMessages), and what it threw, as "class: message" (none where it returned).
struct CParseOutcome {
  bool succeeded = false;
  std::string messages;
  std::optional<std::string> thrown;
};

/// new CParser(dtMgr, true, null) with setParseFileName(parse_file_name), then parse of the
/// preprocessor's output, inside the caller's step on the archive `maker` edits. An error is one
/// the archive's store gave, which Java has no counterpart for.
/// `monitor` is told the line reached and may cancel (Errc::Canceled).
[[nodiscard]] Result<CParseOutcome> parse_c(edit::TypeMaker& maker, std::string_view text, std::string_view parse_file_name,
                                           const ParseMonitor* monitor = nullptr);

/// DefineTable.populateDefineEquates' types: each equate an enum "define_<name>" of its value, in
/// the category of its header's file name (the root for none) and that's "defines", added with the
/// default conflict handler.
[[nodiscard]] Result<void> add_define_equates(edit::TypeMaker& maker, const std::vector<DefineEquate>& equates);

}  // namespace geryon::cparse
