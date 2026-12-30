#include <doctest/doctest.h>

#include <optional>
#include <string>
#include <vector>

#include "analyzers/variadic.hh"

// FormatStringParser as the Variadic Function Signature Override analyzer uses it: what a format
// string asks for, and the types of those arguments, with Java's quirks.

using geryon::analysis::variadic::ArgType;
using geryon::analysis::variadic::Base;
using geryon::analysis::variadic::FormatArgument;
namespace variadic = geryon::analysis::variadic;

namespace {

/// The arguments a format string asks for, as "l:c" each ("-:c" for no length); "null" where
/// Java returns null, "throws" where it throws.
std::string arguments(std::u16string_view format, bool output = true) {
  const auto parsed = variadic::format_arguments(format, output);
  if (!parsed) return "throws";
  if (!*parsed) return "null";
  std::string out;
  for (const FormatArgument& a : **parsed) out += (out.empty() ? "" : " ") + a.length.value_or("-") + ":" + a.conversion;
  return out;
}

std::optional<std::vector<ArgType>> output(std::u16string_view format) {
  const auto parsed = variadic::format_arguments(format, true);
  REQUIRE(parsed);
  if (!*parsed) return std::nullopt;
  return variadic::output_types(**parsed);
}

std::optional<std::vector<ArgType>> input(std::u16string_view format) {
  const auto parsed = variadic::format_arguments(format, false);
  REQUIRE(parsed);
  if (!*parsed) return std::nullopt;
  const auto types = variadic::input_types(**parsed);
  REQUIRE(types);
  return *types;
}

using V = std::vector<ArgType>;

}  // namespace

TEST_CASE("a format string's conversions are read as FormatStringParser reads them") {
  // A defined string comes as its representation, quotes and escapes and all.
  CHECK(arguments(u"\"n=%d hex=%#x str=%s\\n\"") == "-:d -:x -:s");
  CHECK(arguments(u"\"%s %zu\\n\"") == "-:s z:u");
  CHECK(arguments(u"%5.2f %-10.3s %'d %+i") == "-:f -:s -:d -:i");
  CHECK(arguments(u"%*.*d %.*s") == "-:* -:* -:d -:* -:s");
  CHECK(arguments(u"%lld %hhu %qd %ln %hhn") == "ll:d hh:u q:d l:n hh:n");
  CHECK(arguments(u"100%% done") == "");
  CHECK(arguments(u"%%d") == "");
  // Any script's digits make a width.
  CHECK(arguments(u"%١٢d") == "-:d");
  // No specifier: null; a '%' last reads past the end, which only a raw string can have.
  CHECK(arguments(u"\"50%\"") == "null");
  CHECK(arguments(u"50%") == "throws");
  // Pairs that don't go together, and what doesn't parse.
  CHECK(arguments(u"%hs") == "null");
  CHECK(arguments(u"%hf") == "null");
  CHECK(arguments(u"%Ld") == "null");
  CHECK(arguments(u"%5*d") == "null");
  CHECK(arguments(u"%.5.2f") == "null");
  // 'F' is a specifier, with no type.
  CHECK(arguments(u"%F") == "-:F");
  CHECK_FALSE(output(u"%F"));
}

TEST_CASE("a '$' anywhere has the whole string read again by position") {
  CHECK(arguments(u"%2$s %1$d") == "-:d -:s");
  CHECK(arguments(u"%1$*2$d") == "-:d -:d");
  CHECK(arguments(u"%1$.*2$f") == "-:f -:d");
  CHECK(arguments(u"%1$d%%") == "-:d");
  // Spaces are skipped, a space after the '$' as a flag.
  CHECK(arguments(u"%1$ d") == "-:d");
  // "hh" and "ll" aren't read there, nor are pairs verified.
  CHECK(arguments(u"%1$hhd") == "null");
  CHECK(arguments(u"%1$hf") == "h:f");
  // A gap, a missing index, an index written with leading zeros.
  CHECK(arguments(u"%5$s") == "null");
  CHECK(arguments(u"%hf %1$d") == "null");
  CHECK(arguments(u"%01$d") == "null");
  // "%%" in a conversion is taken as its next character.
  CHECK(arguments(u"%1$%%d") == "null");
  // An index past Integer.MAX_VALUE is a NumberFormatException.
  CHECK(arguments(u"%99999999999$d") == "throws");
}

TEST_CASE("printf's arguments are typed as convertToOutputDataTypes types them") {
  CHECK(output(u"%d %i %u %o %x %X %c") == V{{Base::Int}, {Base::Int}, {Base::UInt}, {Base::UInt}, {Base::UInt}, {Base::UInt}, {Base::UChar}});
  CHECK(output(u"%s %p %n %S %C") == V{{Base::Char, 1}, {Base::Void, 1}, {Base::Int, 1}, {Base::WideChar, 1}, {Base::WideChar, 1}});
  CHECK(output(u"%f %e %E %g %G %a %A %Lf") == V{{Base::Double}, {Base::Double}, {Base::Double}, {Base::Double}, {Base::Double}, {Base::Double}, {Base::Double}, {Base::LongDouble}});
  // A '*' is an int.
  CHECK(output(u"%*.*s") == V{{Base::Int}, {Base::Int}, {Base::Char, 1}});
  CHECK(output(u"%hd %hu %hhd %hhu %hn %hhn") == V{{Base::Short}, {Base::UShort}, {Base::Char}, {Base::UChar}, {Base::Short, 1}, {Base::Char, 1}});
  CHECK(output(u"%ld %lu %lx %ln %lld %llu %lln %qu") ==
        V{{Base::Long}, {Base::ULong}, {Base::ULong}, {Base::Long, 1}, {Base::LongLong}, {Base::ULongLong}, {Base::LongLong, 1}, {Base::ULongLong}});
  // 'l' on a double or pointer is an unsigned long; on 's' and 'c' it's not looked at.
  CHECK(output(u"%lf %lp %ls %lc") == V{{Base::ULong}, {Base::ULong}, {Base::Char, 1}, {Base::UChar}});
  CHECK(output(u"%jd %ju %jn %zd %zu %zn %td %tu %tn") == V{{Base::IntMax}, {Base::UIntMax}, {Base::IntMax, 1}, {Base::Size}, {Base::Size}, {Base::Size, 1},
                                                            {Base::PtrDiff}, {Base::Size}, {Base::PtrDiff, 1}});
  CHECK(output(u"no conversions") == V{});
}

TEST_CASE("scanf's arguments are what convertToInputDataTypes gives a pointer to") {
  // A '*' assigns nothing, its conversion skipped; a void pointer is given another.
  CHECK(input(u"%d %s %*d %5s %p") == V{{Base::Int, 1}, {Base::Char, 1}, {Base::Char, 1}, {Base::Void, 2}});
  CHECK(input(u"%n %lf %hhd %zu %c") == V{{Base::Int, 1}, {Base::ULong, 1}, {Base::Char, 1}, {Base::Size, 1}, {Base::UChar, 1}});
  // Two '*' running together, and flags, aren't scanf's.
  CHECK_FALSE(input(u"%**d"));
  CHECK(arguments(u"%-d", false) == "null");
  CHECK(arguments(u"%5s", false) == "-:s");
  // A '*' with nothing after it reads past the list's end.
  CHECK_FALSE(variadic::input_types({{std::nullopt, "*"}}));
}
