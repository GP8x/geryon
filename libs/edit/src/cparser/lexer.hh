#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"

// CParser's tokens: what one C declaration can be made of, as Ghidra's JavaCC
// grammar (C.jj) reads it.
namespace geryon::edit::cparser {

/// CParserConstants' kinds, numbered as JavaCC numbers them: for equal-length matches the lower
/// kind wins, so a keyword beats an identifier of the same text.
enum Kind : int {
  kEof = 0,
  kInteger = 10,
  kFloating = 14,
  kCharacter = 16,
  kString = 17,
  kContinue = 18, kVolatile, kRegister, kUnsigned, kTypedef, kDefault, kDouble, kSizeof, kSwitch, kReturn,
  kExtern, kQuoteC, kStruct, kStatic, kThreadLocal, kSigned, kWhile, kBreak, kUnion, kConst, kDeclspec,
  kPragma, kPragmaFunc, kReadableTo, kCdecl, kStdcall, kFastcall, kVectorcall, kRustcall, kPascalcall,
  kNoreturn, kAlignas, kAlignof, kUnaligned, kPacked, kAttribute, kExtension, kRestrict, kAsm, kInline,
  kStaticAssert, kFloat, kShort, kElse, kCase, kLong, kInt8, kInt16, kInt32, kInt64, kPtr64, kPtr32, kBool,
  kW64, kEnum, kAuto, kVoid, kChar, kGoto, kNear, kFar, kFor, kInt, kIf, kDo, kProtocol, kInterface, kLine,
  kLineAlt,
  kIdentifier = 87,
  kLBrace = 146, kRBrace, kSemicolon, kLParen, kRParen, kLBracket, kRBracket, kComma, kColon, kAssign,
  kHash, kStar, kAmp, kEllipsis, kDot, kPlus, kMinus, kStarAssign, kSlashAssign, kPercentAssign,
  kPlusAssign, kMinusAssign, kShiftLeftAssign, kShiftRightAssign, kAmpAssign, kCaretAssign, kBarAssign,
  kQuestion, kOrOr, kAndAnd, kBar, kCaret, kEqual, kNotEqual, kLess, kGreater, kLessEqual, kGreaterEqual,
  kShiftLeft, kShiftRight, kSlash, kPercent, kPlusPlus, kMinusMinus, kTilde, kBang, kArrow,
};

struct Token {
  Kind kind = kEof;
  std::string image;  ///< as written (UTF-8)
};

/// CParserTokenManager over the whole text, ending with kEof. A character no token or skip
/// matches is an error (TokenMgrError). What would switch the lexer to another state (a pragma,
/// #line, Objective-C) or open a body ("{") is outside the prototype subset: Errc::Unsupported.
[[nodiscard]] Result<std::vector<Token>> tokenize(std::string_view text);

}  // namespace geryon::edit::cparser
