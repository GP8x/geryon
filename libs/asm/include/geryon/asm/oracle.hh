#pragma once

// The port's side of tools/oracle/asm-check.py: the cases OracleAssembler.java wrote,
// answered by the port in the same text.

#include <istream>
#include <memory>
#include <string>

#include "geryon/asm/model.hh"

namespace geryon::assembler {

/// `solve` cases: each "S table constructor site goal-mask goal-value ins ctx next = …" line with
/// the port's answer after " = ".
[[nodiscard]] std::string answer_solve_cases(const Language& language, std::istream& cases);
/// `parse` cases: the parser's tables, then each "P line" the cases name parsed, as
/// OracleAssembler.java writes them.
[[nodiscard]] Result<std::string> answer_parse_cases(const Language& language, std::istream& cases, bool wild = false);
/// `resolve` cases: each "R address line" resolved at its address under the language's default
/// context there, every record as Java's toString writes it.
[[nodiscard]] Result<std::string> answer_resolve_cases(const Language& language, std::istream& cases);
/// `assemble` cases: each "A address line" assembled (assembleLine under the default context
/// there): its bytes, or the failure's kind.
[[nodiscard]] Result<std::string> answer_assemble_cases(std::shared_ptr<const Language> language, std::istream& cases);
/// `wild` cases: each "W address line" with wildcards resolved by the wildcard assembler as its
/// scripts do (Assembler::resolve_wild under the language's default context there): every record,
/// or the failure's kind.
[[nodiscard]] Result<std::string> answer_wild_cases(std::shared_ptr<const Language> language, std::istream& cases);

}  // namespace geryon::assembler
