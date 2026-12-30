// FormatStringAnalyzer, with the FormatStringParser and PcodeFunctionParser it uses: the functions
// that call a printf or scanf whose signature is variadic with a format string last are decompiled,
// and each call whose format string can be found gets its signature overridden there, with a
// parameter for each argument the format string asks for.

#include "variadic.hh"

#include <algorithm>
#include <array>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "analyzers.hh"
#include "geryon/base/java_char.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace variadic {

namespace {

/// A Java exception the parser throws, which nothing up to the decompiler's queue catches.
struct JavaException {
  std::string name;
};

constexpr std::u16string_view kConversions = u"diuofeaFEApcsxXgGnCS";
constexpr std::u16string_view kLengths = u"hljztLq";
constexpr std::u16string_view kFlags = u"0+ -#'";

int size_of(std::u16string_view s) { return static_cast<int>(s.size()); }

/// String.charAt.
char16_t char_at(std::u16string_view s, int i) {
  if (i < 0 || i >= size_of(s)) throw JavaException{"java.lang.StringIndexOutOfBoundsException"};
  return s[static_cast<std::size_t>(i)];
}

/// Character.isDigit: any script's decimal digits.
bool is_digit(char16_t c) { return java_char::digit(c, 10) >= 0; }
bool is_flag(char16_t c) { return kFlags.find(c) != std::u16string_view::npos; }
bool is_length(char16_t c) { return kLengths.find(c) != std::u16string_view::npos; }
bool is_conversion(char16_t c) { return kConversions.find(c) != std::u16string_view::npos; }
std::optional<std::string> detect_length(char16_t c) { return is_length(c) ? std::optional(std::string(1, static_cast<char>(c))) : std::nullopt; }
std::optional<std::string> detect_conversion(char16_t c) {
  return is_conversion(c) ? std::optional(std::string(1, static_cast<char>(c))) : std::nullopt;
}

// The specifier sets, by the specifier's first character.
bool in(std::string_view set, const std::string& specifier) { return set.find(specifier.front()) != std::string_view::npos; }
bool is_double(const std::string& s) { return in("aAeEfFgG", s); }
bool is_unsigned(const std::string& s) { return in("ouxX", s); }
bool is_signed(const std::string& s) { return in("di", s); }
bool is_integer(const std::string& s) { return is_unsigned(s) || is_signed(s); }
bool is_integer_pointer(const std::string& s) { return in("n", s); }
bool is_void_pointer(const std::string& s) { return in("p", s); }

/// FormatParsingData.
struct Parsing {
  std::optional<std::string> conversion, length;
  bool width_done = false, precision_done = false, in_conversion = false;
  int index = 0;
  /// clearData: the index and whether a conversion is under way stay.
  void clear() {
    precision_done = width_done = false;
    length.reset();
    conversion.reset();
  }
};

/// emitPercent: "%%" asks for nothing.
bool emit_percent(std::u16string_view f, int i) { return char_at(f, i) == u'%' && i + 1 < size_of(f) && char_at(f, i + 1) == u'%'; }

/// skipFlags: where the last flag is.
int skip_flags(std::u16string_view f, int i) {
  while (is_flag(char_at(f, i))) ++i;
  return i - 1;
}

/// skipIntegers: where the last digit is; one back for a length or specifier where a digit was
/// wanted, -1 for anything else.
int skip_integers(std::u16string_view f, int i) {
  if (const char16_t c = char_at(f, i); !is_digit(c)) return is_length(c) || is_conversion(c) ? i - 1 : -1;
  while (is_digit(char_at(f, i))) ++i;
  return i - 1;
}

/// parseFormatString: each conversion's text after its '%', through its specifier; none if one has
/// no specifier. A '%' last reads past the end.
std::optional<std::vector<std::u16string>> split(std::u16string_view f) {
  std::vector<std::u16string> out;
  std::u16string current;
  for (int i = 0; i < size_of(f); i++) {
    char16_t c = char_at(f, i);
    if (c != u'%') continue;
    if (emit_percent(f, i)) {
      ++i;
      continue;
    }
    ++i;
    c = char_at(f, i);
    while (!is_conversion(c)) {
      current += c;
      ++i;
      if (i >= size_of(f)) return std::nullopt;
      c = char_at(f, i);
    }
    out.push_back(current + c);
    current.clear();
  }
  return out;
}

/// verifyConversionPair.
bool verify(const std::optional<std::string>& length, const std::string& conversion) {
  if (!length || *length == "l") return true;
  return (*length == "L" && is_double(conversion)) || (*length != "L" && (is_integer(conversion) || is_integer_pointer(conversion)));
}

/// preprocessChar: a '$', or a flag of scanf's, fails it; flags are skipped.
int preprocess(std::u16string_view f, int i, bool output) {
  const char16_t c = char_at(f, i);
  if (c == u'$') return -1;
  if (is_flag(c)) {
    if (!output) return -1;
    i = skip_flags(f, i);
  }
  return i;
}

/// handleOutputConversionArgument: a width, then a precision, each digits or a '*'.
int output_argument(std::u16string_view f, int i, Parsing& data, std::vector<FormatArgument>& list) {
  const char16_t c = char_at(f, i);
  if (!data.precision_done && !data.width_done && c != u'.') {
    if (c == u'*') {
      list.push_back({std::nullopt, "*"});
    } else {
      i = skip_integers(f, i);
    }
    if (i == -1) return i;
    data.width_done = true;
  } else if (data.width_done && c != u'.') {
    return -1;
  } else if (!data.precision_done && c == u'.') {
    if (i + 1 < size_of(f) && char_at(f, i + 1) == u'*') {
      ++i;
      list.push_back({std::nullopt, "*"});
    } else {
      i = skip_integers(f, i + 1);
    }
    if (i == -1) return i;
    data.precision_done = true;
  } else {
    return -1;
  }
  return i;
}

/// handleInputConversionArgument: a '*' (nothing assigned), or a width.
int input_argument(std::u16string_view f, int i, Parsing& data, std::vector<FormatArgument>& list) {
  const char16_t c = char_at(f, i);
  if (c == u'*') {
    list.push_back({std::nullopt, "*"});
  } else if (is_digit(c)) {
    i = skip_integers(f, i + 1);
    if (i == -1) return i;
    data.precision_done = true;
  } else {
    return -1;
  }
  return i;
}

/// convertToFormatArguments: one conversion's arguments onto the list; false where the conversion
/// isn't one it reads.
bool convert(std::u16string_view f, std::vector<FormatArgument>& list, bool output) {
  Parsing data;
  for (int i = 0; i < size_of(f); i++) {
    const char16_t c = char_at(f, i);
    i = preprocess(f, i, output);
    if (i == -1) return false;
    if (is_flag(c)) continue;
    if (data.length) {
      // addArgumentWithModifier.
      data.conversion = detect_conversion(c);
      if (!data.conversion || !verify(data.length, *data.conversion)) return false;
      list.push_back({data.length, *data.conversion});
      return true;
    }
    data.length = detect_length(c);
    if (!data.length) {
      data.conversion = detect_conversion(c);
      if (data.conversion) {
        if (!verify(data.length, *data.conversion)) return false;
        list.push_back({data.length, *data.conversion});
        return true;
      }
      if (data.precision_done) return false;
      if (!is_digit(c) && c != u'.' && c != u'*') return false;
      i = output ? output_argument(f, i, data, list) : input_argument(f, i, data, list);
      if (i == -1) return false;
    } else if (i + 1 < size_of(f)) {
      // initiateLengthModifierExtension: "hh" and "ll".
      const char16_t next = char_at(f, i + 1);
      if ((*data.length == "h" && next == u'h') || (*data.length == "l" && next == u'l')) {
        data.length = *data.length + static_cast<char>(next);
        ++i;
      }
    }
  }
  return true;
}

/// Integer.parseInt of digits isDigit took.
int parse_int(std::u16string_view digits) {
  const auto value = java_char::parse_integer(digits, 10, false);
  if (!value) throw JavaException{"java.lang.NumberFormatException"};
  return static_cast<int>(*value);
}

/// Integer.toString(n).length().
int decimal_length(int n) { return static_cast<int>(std::to_string(n).size()); }

/// locateParameterIndex: n of "%n$" or "*n$" at `i`; 0 where there's none.
int locate_index(std::u16string_view f, int i) {
  char16_t c = char_at(f, i);
  if (c != u'%' && c != u'*') return 0;
  ++i;
  c = char_at(f, i);
  std::u16string digits;
  while (is_digit(c)) {
    digits += c;
    ++i;
    c = char_at(f, i);
  }
  if (c != u'$' || digits.empty() || parse_int(digits) == 0) return 0;
  return parse_int(digits);
}

using Positions = std::map<int, FormatArgument>;

/// handlePrecisionForParameters.
int positional_precision(std::u16string_view f, int i, Parsing& data, Positions& map) {
  if (i + 1 < size_of(f) && char_at(f, i + 1) == u'*') {
    ++i;
    const int index = locate_index(f, i);
    if (index == 0) return -1;
    i += decimal_length(index) + 1;
    map[index] = {std::nullopt, "d"};
  } else {
    i = skip_integers(f, i + 1);
    if (i == -1) return -1;
  }
  data.precision_done = true;
  return i;
}

/// handleOutputConversionForParameters. A '*' with no index stays where it is, the width not done.
int positional_width(std::u16string_view f, int i, Parsing& data, Positions& map) {
  if (char_at(f, i) == u'*') {
    const int index = locate_index(f, i);
    if (index == 0) return i;
    i += decimal_length(index) + 1;
    map[index] = {std::nullopt, "d"};
  } else {
    i = skip_integers(f, i);
    if (i == -1) return i;
  }
  data.width_done = true;
  return i;
}

/// searchWithNullModifier.
int null_modifier(std::u16string_view f, int i, Parsing& data, Positions& map) {
  const char16_t c = char_at(f, i);
  data.conversion = detect_conversion(c);
  if (data.conversion) {
    map[data.index] = {data.length, *data.conversion};
    data.in_conversion = false;
    return i;
  }
  if (data.precision_done) return -1;
  if (!is_digit(c) && c != u'.' && c != u'*') return -1;
  if (!data.precision_done && !data.width_done && c != u'.') return positional_width(f, i, data, map);
  if (data.width_done && c != u'.') return -1;
  if (!data.precision_done && c == u'.') return positional_precision(f, i, data, map);
  return -1;
}

/// analyzeFormatStringWithParameters: the whole string again, each conversion numbered. Spaces are
/// skipped everywhere; "hh" and "ll" aren't read here, nor are pairs verified; a later conversion
/// of an index replaces an earlier one; the indices must run from 1 without a gap.
std::optional<std::vector<FormatArgument>> positional(std::u16string_view f) {
  Parsing data;
  Positions map;
  for (int i = 0; i < size_of(f); i++) {
    const char16_t c = char_at(f, i);
    if (c == u' ') continue;
    if (c == u'%') {
      if (emit_percent(f, i)) {
        // On it goes as the '%' it read, which a conversion under way takes as its next character.
        ++i;
      } else {
        data.in_conversion = true;
        data.clear();
        data.index = locate_index(f, i);
        if (data.index == 0) return std::nullopt;
        // At the '$', unless the index was written with leading zeros.
        i += decimal_length(data.index) + 1;
        if (is_flag(char_at(f, i + 1))) i = skip_flags(f, i + 1);
        continue;
      }
    }
    if (!data.in_conversion) continue;
    if (data.length) {
      data.conversion = detect_conversion(c);
      if (!data.conversion) return std::nullopt;
      map[data.index] = {data.length, *data.conversion};
      data.in_conversion = false;
      continue;
    }
    data.length = detect_length(c);
    if (!data.length) {
      i = null_modifier(f, i, data, map);
      if (i == -1) return std::nullopt;
    }
  }
  // convertMapToList.
  std::vector<FormatArgument> out;
  for (int i = 1; i <= static_cast<int>(map.size()); i++) {
    const auto found = map.find(i);
    if (found == map.end()) return std::nullopt;
    out.push_back(found->second);
  }
  return out;
}

/// conversionSpecifierToDataType: 'F' among those it has none for.
std::optional<ArgType> specifier_type(const std::string& s) {
  switch (s.front()) {
    case 'd':
    case 'i': return ArgType{Base::Int};
    case 'o':
    case 'u':
    case 'x':
    case 'X': return ArgType{Base::UInt};
    case 'p': return ArgType{Base::Void, 1};
    case 's': return ArgType{Base::Char, 1};
    case 'n': return ArgType{Base::Int, 1};
    case 'c': return ArgType{Base::UChar};
    case 'a':
    case 'A':
    case 'g':
    case 'G':
    case 'e':
    case 'E':
    case 'f': return ArgType{Base::Double};
    case 'S':
    case 'C': return ArgType{Base::WideChar, 1};
    default: return std::nullopt;
  }
}

/// convertPairToDataType. 's' and 'c' take no length ("%ls" is a char *); "%lf" and "%lp" are
/// unsigned longs; 'z' is size_t whatever the specifier.
std::optional<ArgType> pair_type(const std::optional<std::string>& length, const std::string& s) {
  if (!length || s == "c" || s == "s" || s == "C" || s == "S") return specifier_type(s);
  const int pointer = is_integer_pointer(s) ? 1 : 0;
  const std::string& l = *length;
  if (l == "h") return pointer != 0 ? ArgType{Base::Short, 1} : ArgType{is_signed(s) ? Base::Short : Base::UShort};
  if (l == "hh") return pointer != 0 ? ArgType{Base::Char, 1} : ArgType{is_signed(s) ? Base::Char : Base::UChar};
  if (l == "l") {
    if (pointer != 0) return ArgType{Base::Long, 1};
    if (s == "s" || s == "c") return ArgType{Base::WideChar, 1};  // never: those went first
    return ArgType{is_signed(s) ? Base::Long : Base::ULong};
  }
  if (l == "ll" || l == "q") return pointer != 0 ? ArgType{Base::LongLong, 1} : ArgType{is_signed(s) ? Base::LongLong : Base::ULongLong};
  if (l == "j") return ArgType{is_unsigned(s) ? Base::UIntMax : Base::IntMax, pointer};
  if (l == "z") return ArgType{Base::Size, pointer};
  if (l == "t") return ArgType{is_unsigned(s) ? Base::Size : Base::PtrDiff, pointer};
  if (l == "L") return ArgType{Base::LongDouble};
  return std::nullopt;
}

}  // namespace

Result<std::optional<std::vector<FormatArgument>>> format_arguments(std::u16string_view format, bool output) {
  try {
    const auto pieces = split(format);
    if (!pieces) return std::optional<std::vector<FormatArgument>>();
    std::vector<FormatArgument> list;
    for (const std::u16string& piece : *pieces) {
      if (convert(piece, list, output)) continue;
      // A '$' in any of them: all of it again, by position.
      if (std::ranges::any_of(*pieces, [](const std::u16string& p) { return p.find(u'$') != std::u16string::npos; })) return positional(format);
      return std::optional<std::vector<FormatArgument>>();
    }
    return std::optional(std::move(list));
  } catch (const JavaException& e) {
    return fail(Errc::InvalidArgument, e.name);
  }
}

std::optional<std::vector<ArgType>> output_types(const std::vector<FormatArgument>& arguments) {
  std::vector<ArgType> out;
  for (const FormatArgument& a : arguments) {
    const auto type = pair_type(a.length, a.conversion == "*" ? std::string("d") : a.conversion);
    if (!type) return std::nullopt;
    out.push_back(*type);
  }
  return out;
}

Result<std::optional<std::vector<ArgType>>> input_types(const std::vector<FormatArgument>& arguments) {
  std::vector<ArgType> out;
  for (std::size_t i = 0; i < arguments.size(); i++) {
    const FormatArgument& a = arguments[i];
    if (a.conversion == "*") {
      if (i + 1 >= arguments.size()) return fail(Errc::InvalidArgument, "java.lang.IndexOutOfBoundsException");
      if (arguments[i + 1].conversion == "*") return std::optional<std::vector<ArgType>>();
      ++i;
      continue;
    }
    auto type = pair_type(a.length, a.conversion);
    if (!type) return std::optional<std::vector<ArgType>>();
    // What isn't a pointer already is given one, and a void pointer another.
    if (type->pointers == 0 || is_void_pointer(a.conversion)) ++type->pointers;
    out.push_back(*type);
  }
  return std::optional(std::move(out));
}

}  // namespace variadic

namespace {

using program::Address;
using program::AddressSet;
using variadic::ArgType;
using variadic::Base;

constexpr std::string_view kName = "Variadic Function Signature Override";
constexpr std::string_view kBookmarks = "Create Analysis Bookmarks";
constexpr std::array<std::string_view, 2> kVariadic = {"printf", "scanf"};  // VARIADIC_SUBSTRINGS
constexpr std::string_view kInput = "scanf";                               // INPUT_FUNCTION_SUBSTRING
constexpr int kCall = 7;
constexpr int kMaxDepth = 64;
/// How many functions are decompiled before what they found is written, to bound what's held.
constexpr std::size_t kBatch = 64;

/// A Java exception that ends the decompiles (DecompilerConcurrentQ disposes of its queue).
struct Thrown {
  std::string name;
};

/// UTF-16 as Java holds a string, from code points (a lone surrogate stays one).
std::u16string utf16_of(const std::u32string& s) {
  std::u16string out;
  for (const char32_t cp : s) {
    if (cp > 0xffff) {
      out += static_cast<char16_t>(0xd800 + ((cp - 0x10000) >> 10));
      out += static_cast<char16_t>(0xdc00 + ((cp - 0x10000) & 0x3ff));
    } else {
      out += static_cast<char16_t>(cp);
    }
  }
  return out;
}

/// A Java string as UTF-8, a lone surrogate '?' as Java's encoder makes it.
std::string utf8_of(std::u16string_view s) {
  std::string out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    char32_t cp = s[i];
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < s.size() && s[i + 1] >= 0xdc00 && s[i + 1] <= 0xdfff) {
      cp = 0x10000 + ((cp - 0xd800) << 10) + (s[++i] - 0xdc00);
    } else if (cp >= 0xd800 && cp <= 0xdfff) {
      cp = '?';
    }
    if (cp < 0x80) {
      out += static_cast<char>(cp);
    } else if (cp < 0x800) {
      out += static_cast<char>(0xc0 | (cp >> 6));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      out += static_cast<char>(0xe0 | (cp >> 12));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    } else {
      out += static_cast<char>(0xf0 | (cp >> 18));
      out += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
      out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
      out += static_cast<char>(0x80 | (cp & 0x3f));
    }
  }
  return out;
}

/// String.strip: Character.isWhitespace off both ends.
std::string strip(std::string_view name) {
  const std::u16string s = java_char::utf16(name);
  std::size_t first = 0, last = s.size();
  while (first < last && java_char::is_whitespace(s[first])) ++first;
  while (last > first && java_char::is_whitespace(s[last - 1])) --last;
  if (first == 0 && last == s.size()) return std::string(name);
  return utf8_of(std::u16string_view(s).substr(first, last - first));
}

/// A variadic function with a format string: its parameters' types and its return type
/// (namesToParameters and namesToReturn).
struct Variadic {
  std::vector<program::VarType> params;
  program::VarType result;
};

/// FunctionCallData.
struct CallData {
  Address at;
  std::string name;
  std::u16string format;
};

/// One run of the analyzer over what it's given.
class Run {
 public:
  Run(Manager& manager, std::string_view analyzer, bool bookmarks)
      : manager_(manager),
        analyzer_(analyzer),
        model_(manager.model()),
        program_(manager.program()),
        types_(model_.types()),
        settings_(model_.data_settings()),
        functions_(model_.functions()),
        symbols_(model_.symbols()),
        bookmarks_(bookmarks) {}

  Result<void> run(const AddressSet& selection) {
    find_strings();
    find_variadic();
    std::vector<Address> callers;
    for (const program::Function* f : edit::Editor::functions_overlapping(selection, model_)) {
      if (manager_.monitor().canceled()) return {};
      if (calls_variadic(*f)) callers.push_back(f->entry);
    }
    // Msg.info's "No functions detected ..." goes to the application log only.
    if (callers.empty()) return {};
    std::ranges::sort(callers);
    callers.erase(std::unique(callers.begin(), callers.end()), callers.end());
    return decompile(callers);
  }

 private:
  // --- the format strings (DefinedStringIterator) ---------------------------------------------

  /// What getAllInitializedAddressSet holds of the address. (A mapped block is taken as far as it
  /// shows loaded, initialized memory.)
  [[nodiscard]] bool initialized(Address a) {
    const program::MemoryBlock* b = program_.block_at(a);
    if (b == nullptr) return false;
    if (b->initialized()) return true;
    if (!b->mapped()) return false;
    if (!mapped_) mapped_ = program_.loaded_and_initialized();
    return mapped_->contains(a);
  }

  [[nodiscard]] const program::DataTypeRecord* base_of(std::int64_t type) const { return types_.find(types_.typedef_base(type)); }

  /// ArrayStringable.getArrayStringable of an element type, through typedefs.
  [[nodiscard]] bool array_stringable(std::int64_t element) const {
    const program::DataTypeRecord* t = base_of(element);
    return t != nullptr && t->builtin != nullptr && t->builtin->array_string >= 0;
  }

  /// StringDataInstance.isStringDataType.
  [[nodiscard]] bool string_type(std::int64_t type) const {
    const program::DataTypeRecord* t = base_of(type);
    if (t == nullptr) return false;
    if (t->builtin != nullptr && t->builtin->repr == "AbstractStringDataType") return true;
    return t->kind == program::TypeKind::Array && array_stringable(t->target);
  }

  /// containsStringDataType.
  [[nodiscard]] bool contains_string(std::int64_t type, int depth) const {
    if (depth > kMaxDepth) return false;
    if (string_type(type)) return true;
    const program::DataTypeRecord* t = types_.find(type);
    if (t == nullptr) return false;
    switch (t->kind) {
      case program::TypeKind::Array: return t->count != 0 && contains_string(t->target, depth + 1);
      case program::TypeKind::Composite:
        // A structure's defined components with a length; any of a union's.
        return std::ranges::any_of(t->components, [&](const program::TypeComponent& c) {
          return (t->is_union || c.length != 0) && contains_string(c.type, depth + 1);
        });
      case program::TypeKind::Typedef: return contains_string(types_.typedef_base(type), depth + 1);
      default: return false;
    }
  }

  /// One data item of the iterator: a string goes in the map if its representation has a '%' in
  /// it; an array, structure or union that may hold strings is gone through.
  void visit(Address a, std::int64_t type, int length, int depth) {
    if (depth > kMaxDepth) return;
    const program::DefinedData data{a, type, length};
    if (initialized(a) && program::string_data(program_, types_, settings_, data).is_string) {
      auto text = program::value_representation(program_, types_, settings_, nullptr, data);
      if (text && text->find('%') != std::string::npos) strings_[a] = std::move(*text);
      return;
    }
    const program::DataTypeRecord* t = base_of(type);
    if (t == nullptr) return;
    if (t->kind == program::TypeKind::Array) {
      // DataComponentIterator over each element; elements that can hold no string aren't looked at.
      if (!contains_string(t->target, 0)) return;
      // ArrayDB.getElementLength: a fixed-length element's aligned length, else the stored one.
      const int element = types_.length(t->target) > 0 ? types_.aligned_length(t->target) : t->length;
      for (int i = 0; i < t->count; ++i) {
        visit(Address{a.space, a.offset + static_cast<std::uint64_t>(i) * static_cast<std::uint64_t>(element)}, t->target, element, depth + 1);
      }
    } else if (t->kind == program::TypeKind::Composite && contains_string(t->id, 0)) {
      // StructDtcIterator over a structure's defined components, those of no length, bit-fields
      // and those past the data left out; a union's each in turn. (Java takes the component
      // getComponentContaining gives at the offset, which is this one but where a zero-length or
      // bit-field component comes first there.)
      for (const program::TypeComponent& c : t->components) {
        if (!t->is_union && (c.length == 0 || program::type_kind(c.type) == program::TypeKind::BitField || c.offset >= length)) continue;
        visit(Address{a.space, a.offset + static_cast<std::uint64_t>(c.offset)}, c.type, c.length, depth + 1);
      }
    }
  }

  /// run()'s map of format strings by address: the defined data in initialized memory.
  void find_strings() {
    for (const auto& [address, data] : model_.defined_data()) {
      if (!initialized(address)) continue;
      visit(data.address, data.type, data.length, 0);
    }
  }

  // --- the variadic functions ------------------------------------------------------------------

  /// isCharPointer: through typedefs to a pointer, whose own target is one of the char types.
  [[nodiscard]] bool char_pointer(const program::VarType& type) const {
    std::optional<std::int64_t> target;
    if (type.kind == program::VarType::Kind::Pointer) {
      if (type.target == nullptr || type.target->kind != program::VarType::Kind::Stored) return false;
      target = type.target->id;
    } else if (type.kind == program::VarType::Kind::Stored) {
      const program::DataTypeRecord* t = base_of(type.id);
      if (t == nullptr || t->kind != program::TypeKind::Pointer) return false;
      target = t->target;
    } else {
      return false;
    }
    const program::DataTypeRecord* pointee = types_.find(*target);
    if (pointee == nullptr || pointee->builtin == nullptr) return false;
    static constexpr std::array<std::string_view, 6> kChars = {
        "ghidra.program.model.data.CharDataType",     "ghidra.program.model.data.SignedCharDataType", "ghidra.program.model.data.UnsignedCharDataType",
        "ghidra.program.model.data.WideCharDataType", "ghidra.program.model.data.WideChar16DataType", "ghidra.program.model.data.WideChar32DataType"};
    return std::ranges::find(kChars, pointee->builtin->class_name) != kChars.end();
  }

  /// The variadic functions with a format string whose names hold "printf" or "scanf", memory
  /// functions then external ones, by stripped name.
  void find_variadic() {
    for (const program::Function& f : functions_.all()) {
      const std::string name = strip(symbols_.name(*f.symbol));
      // usesVariadicFormatString.
      if (!functions_.resolved(f).varargs()) continue;
      const std::vector<program::Variable> params = functions_.parameters(f);
      if (params.empty() || !char_pointer(functions_.data_type(params.back()))) continue;
      if (std::ranges::none_of(kVariadic, [&](std::string_view s) { return name.find(s) != std::string::npos; })) continue;
      Variadic v;
      for (const program::Variable& p : params) v.params.push_back(functions_.data_type(p));
      v.result = functions_.data_type(functions_.return_value(functions_.resolved(f)), true);
      variadic_.insert_or_assign(name, std::move(v));
    }
  }

  /// getCalledFunctions: whether a call from the body goes to a function of one of those names.
  [[nodiscard]] bool calls_variadic(const program::Function& f) const {
    const auto& from = model_.references().from();
    for (const auto& [first, last] : f.body) {
      for (auto it = from.lower_bound(first); it != from.end() && it->first <= last; ++it) {
        for (const program::Reference& ref : it->second) {
          if (!program::flow_type_info(model_.ref_type_name(ref.type)).call) continue;
          const program::Function* callee = model_.function_at(ref.to);
          if (callee != nullptr && variadic_.contains(symbols_.name(*callee->symbol))) return true;
        }
      }
    }
    return false;
  }

  // --- the decompiles ----------------------------------------------------------------------------

  /// ParallelDecompiler.decompileFunctions with VariadicSignatureDecompileConfigurer and the
  /// callback's 60 seconds. Ghidra writes from its threads as each finishes, in no set order; here
  /// a batch at a time, in entry order. A Java exception in the callback ends all of it there.
  Result<void> decompile(const std::vector<Address>& callers) {
    auto pool = decomp::DecompilerPool::open(model_, analysis_pool_options(manager_));
    if (!pool) return std::unexpected(pool.error());
    auto setup = std::make_shared<decomp::DecompileSetup>();
    // new DecompileOptions() with grabFromProgram: the prototype model and output language.
    setup->options = decomp::analysis_decompile_options(true);
    setup->c_code = false;
    setup->syntax_tree = true;
    setup->style = "normalize";
    setup->timeout = std::chrono::seconds(60);
    const decomp::Ids ids(program_.profile());
    for (std::size_t first = 0; first < callers.size(); first += kBatch) {
      if (manager_.monitor().canceled()) return {};
      std::mutex mutex;
      std::map<Address, Result<decomp::Decompiled>> results;
      for (std::size_t i = first; i < std::min(first + kBatch, callers.size()); ++i) {
        const program::Function* f = model_.function_at(callers[i]);
        if (f == nullptr) continue;
        const Address entry = callers[i];
        (*pool)->submit(*f, decomp::DecompilerPool::Priority::Batch,
                        [&, entry](const program::Function&, Result<decomp::Decompiled> done) {
                          const std::lock_guard<std::mutex> lock(mutex);
                          results.emplace(entry, std::move(done));
                        },
                        setup);
      }
      (*pool)->wait();
      for (auto& [entry, result] : results) {
        if (manager_.monitor().canceled()) return {};
        // getHighFunction is null for a decompile that failed or timed out.
        if (!result || result->status != decomp::Decompiled::Status::Ok) continue;
        auto decoded = decomp::decode_function(ids, program_.addresses(), result->output);
        if (!decoded) {
          manager_.log(analyzer_, decoded.error().message);
          continue;
        }
        if (!decoded->tree) continue;
        auto done = process(entry, *decoded->tree);
        if (!done) return std::unexpected(done.error());
        if (!*done) return {};  // Msg.error: "Error: could not decompile functions with ParallelDecompiler"
      }
    }
    return {};
  }

  /// The callback's process(): the calls found, then each overridden. False where Java throws.
  Result<bool> process(Address entry, const decomp::HighTree& tree) {
    try {
      const std::vector<CallData> calls = call_data(tree);
      const program::Function* f = model_.function_at(entry);
      if (f == nullptr) return true;
      const std::int64_t id = f->symbol->id;
      for (const CallData& call : calls) {
        if (auto r = override_call(id, call); !r) return std::unexpected(r.error());
      }
      return true;
    } catch (const Thrown&) {
      return false;
    }
  }

  // --- PcodeFunctionParser ----------------------------------------------------------------------

  /// convertAddressToRamSpace: the address as Address.toString(false) writes it, read back by the
  /// program's factory (the default space first): a constant, register or unique offset becomes a
  /// default-space address. ProgramAddressFactory reads "Stack[...]" back to the stack address, and
  /// a segmented space "ssss:oooo" back to its own address. None where nothing reads it. (A constant
  /// in a program whose default space is segmented isn't read as that space's flat offset, as Java
  /// would.) A varnode in the join space (Java's VARIABLE space, at an offset it allocates) is
  /// taken as none.
  [[nodiscard]] std::optional<Address> ram_address(const decomp::HighVarnode& v) const {
    if (v.space == nullptr) return std::nullopt;
    if (v.space->is_stack() || v.space->segmented) return Address{v.space, v.offset};
    return program_.addresses().parse(program::ghidra_address_string(Address{v.space, v.offset}, std::nullopt, false));
  }

  /// parseFunctionForCallData: the ops in SequenceNumber order; each CALL to a function of one of
  /// the names, with an argument past its parameters, whose format string is found.
  [[nodiscard]] std::vector<CallData> call_data(const decomp::HighTree& tree) const {
    std::vector<int> order(tree.ops.size());
    std::iota(order.begin(), order.end(), 0);
    std::ranges::sort(order, [&](int a, int b) {
      const decomp::HighOp& x = tree.ops[static_cast<std::size_t>(a)];
      const decomp::HighOp& y = tree.ops[static_cast<std::size_t>(b)];
      if (x.address != y.address) return x.address < y.address;
      return static_cast<std::int32_t>(x.uniq) < static_cast<std::int32_t>(y.uniq);
    });
    std::vector<CallData> out;
    for (const int index : order) {
      const decomp::HighOp& op = tree.ops[static_cast<std::size_t>(index)];
      if (op.code != kCall || op.inputs.empty() || op.inputs.front() < 0) continue;
      const decomp::HighVarnode& target = tree.varnodes[static_cast<std::size_t>(op.inputs.front())];
      if (target.space == nullptr) continue;
      const program::Function* callee = model_.function_at(Address{target.space, target.offset});
      if (callee == nullptr) continue;
      const std::string name = symbols_.name(*callee->symbol);
      if (!variadic_.contains(name)) continue;
      // The inputs are the call's target and then its arguments.
      const std::size_t count = functions_.parameters(*callee).size();
      if (op.inputs.size() <= count) continue;
      if (!defined_format(tree, op, count, name, out)) hidden_format(tree, op, *callee, count, name, out);
    }
    return out;
  }

  [[nodiscard]] static const decomp::HighVarnode& input(const decomp::HighTree& tree, const decomp::HighOp& op, std::size_t slot) {
    if (op.inputs[slot] < 0) throw Thrown{"java.lang.NullPointerException"};
    return tree.varnodes[static_cast<std::size_t>(op.inputs[slot])];
  }

  /// searchForVariadicCallData: the argument after the parameters (the format string, the last
  /// of them), as a string in the map, or an offcut into a top-level one.
  bool defined_format(const decomp::HighTree& tree, const decomp::HighOp& op, std::size_t count, const std::string& name, std::vector<CallData>& out) const {
    const decomp::HighVarnode& v = input(tree, op, count);
    if (v.space == nullptr) return false;
    const std::optional<Address> ram = ram_address(v);
    if (ram) {
      if (const auto found = strings_.find(*ram); found != strings_.end()) {
        out.push_back({op.address, name, java_char::utf16(found->second)});
        return true;
      }
    }
    // getDataContaining(null).
    if (!ram) throw Thrown{"java.lang.NullPointerException"};
    const program::DefinedData* containing = model_.defined_data_containing(*ram);
    if (containing == nullptr || !strings_.contains(containing->address)) return false;
    const program::StringData offcut =
        program::string_data(program_, types_, settings_, *containing, static_cast<int>(ram->offset - containing->address.offset));
    if (offcut.offcut_invalid || !offcut.value) return false;
    out.push_back({op.address, name, utf16_of(*offcut.value)});
    return true;
  }

  /// searchForHiddenFormatStrings: a constant argument for the format string, read as the
  /// parameter's pointer says. getParameter is the called function's own: a thunk's own variables,
  /// not its thunked function's, so for a thunk there's mostly no parameter.
  void hidden_format(const decomp::HighTree& tree, const decomp::HighOp& op, const program::Function& callee, std::size_t count,
                     const std::string& name, std::vector<CallData>& out) const {
    // getParameter(-1) of a function with no parameters is an IndexOutOfBoundsException.
    if (count == 0) throw Thrown{"java.lang.IndexOutOfBoundsException"};
    const std::size_t slot = count - 1;
    const program::Variable* param = slot < callee.auto_params.size()                         ? &callee.auto_params[slot]
                                     : slot - callee.auto_params.size() < callee.params.size() ? &callee.params[slot - callee.auto_params.size()]
                                                                                               : nullptr;
    if (param == nullptr || param->source == symbols_.default_source) return;
    // instanceof Pointer, without looking through typedefs; its target, none for "pointer".
    const program::VarType type = functions_.data_type(*param);
    std::optional<program::VarType> target;
    if (type.kind == program::VarType::Kind::Pointer) {
      if (type.target == nullptr) throw Thrown{"java.lang.NullPointerException"};  // charType.getDefaultSettings()
      target = *type.target;
    } else if (type.kind == program::VarType::Kind::Stored) {
      const program::DataTypeRecord* t = types_.find(type.id);
      if (t == nullptr || t->kind != program::TypeKind::Pointer) return;
      if (t->target < 0) throw Thrown{"java.lang.NullPointerException"};
      target = program::VarType::stored(t->target);
    } else {
      return;
    }
    // findNullTerminatedString: of a constant only.
    const decomp::HighVarnode& v = input(tree, op, slot + 1);
    if (v.space == nullptr || v.space->type != program::SpaceType::Constant) return;
    const std::optional<Address> ram = ram_address(v);
    if (!ram) throw Thrown{"java.lang.NullPointerException"};
    if (target->kind != program::VarType::Kind::Stored) return;  // undefined or void: no string
    const auto value = program::probed_string(program_, types_, settings_, *ram, target->id);
    if (!value) return;
    std::u16string format = utf16_of(*value);
    if (format.find(u'%') == std::u16string::npos) return;
    out.push_back({op.address, name, std::move(format)});
  }

  // --- the overrides -----------------------------------------------------------------------------

  [[nodiscard]] edit::TypeSpec builtin(std::string_view simple) const {
    const std::string wanted = "ghidra.program.model.data." + std::string(simple);
    for (const compat::BuiltinType& b : program_.profile().builtins) {
      if (b.class_name == wanted) return edit::TypeSpec::of(b);
    }
    return edit::TypeSpec::stored(0);
  }

  /// A parameter's or return's type as a type to resolve: the type it is.
  [[nodiscard]] edit::TypeSpec spec_of(const program::VarType& t, int depth = 0) const {
    switch (t.kind) {
      case program::VarType::Kind::Stored: return edit::TypeSpec::stored(t.id);
      case program::VarType::Kind::Undefined:
        if (t.size <= 0) return edit::TypeSpec::stored(0);
        if (t.size <= 8) return builtin("Undefined" + std::to_string(t.size) + "DataType");
        return edit::TypeSpec::array(builtin("Undefined1DataType"), t.size);
      case program::VarType::Kind::Void: return builtin("VoidDataType");
      case program::VarType::Kind::Pointer: {
        if (t.target == nullptr || depth > kMaxDepth) {
          edit::TypeSpec p;
          p.kind = edit::TypeSpec::Kind::Pointer;
          p.count = t.size;
          return p;
        }
        return edit::TypeSpec::pointer(spec_of(*t.target, depth + 1), t.size);
      }
      case program::VarType::Kind::Placeholder: {
        edit::DefinedType s;
        s.what = edit::DefinedType::What::Structure;
        for (std::size_t at = 0; at < t.category.size();) {
          const std::size_t slash = t.category.find('/', at);
          const std::size_t end = slash == std::string::npos ? t.category.size() : slash;
          if (end > at) s.category.push_back(t.category.substr(at, end - at));
          at = end + 1;
        }
        s.name = t.name;
        return edit::TypeSpec::of(std::move(s));
      }
    }
    return edit::TypeSpec::stored(0);
  }

  /// lookupTypeDef: the first typedef of that name (or a .conflict of it) on an integer, else a
  /// typedef in the root category made up on `fallback` (Msg.warn says so, to the application log).
  /// The parser keeps what it found for the run.
  [[nodiscard]] edit::TypeSpec typedef_named(Base which, std::string_view name, std::string_view fallback) {
    if (const auto known = typedefs_.find(which); known != typedefs_.end()) return known->second;
    std::optional<edit::TypeSpec> found;
    for (const program::DataTypeRecord* t : types_.named_like(name)) {
      if (t->kind != program::TypeKind::Typedef) continue;
      const program::DataTypeRecord* base = base_of(t->id);
      // AbstractIntegerDataType: the integers, chars and bool, not LEB128.
      if (base != nullptr && base->builtin != nullptr && base->builtin->is_signed >= 0 && base->builtin->repr != "AbstractLeb128DataType") {
        found = edit::TypeSpec::stored(t->id);
        break;
      }
    }
    if (!found) {
      edit::DefinedType made;
      made.what = edit::DefinedType::What::Typedef;
      made.name = std::string(name);
      made.target = builtin(fallback);
      found = edit::TypeSpec::of(std::move(made));
    }
    typedefs_.emplace(which, *found);
    return *found;
  }

  /// getIntegralPointerType: int where a pointer's as big as an int and smaller than a long, else long.
  [[nodiscard]] std::string_view integral_pointer(bool is_signed) const {
    const auto& o = types_.organization();
    if (o.pointer_size < o.long_size && o.pointer_size >= o.int_size) return is_signed ? "IntegerDataType" : "UnsignedIntegerDataType";
    return is_signed ? "LongDataType" : "UnsignedLongDataType";
  }

  [[nodiscard]] edit::TypeSpec spec_of(const ArgType& a) {
    edit::TypeSpec out;
    switch (a.base) {
      case Base::Int: out = builtin("IntegerDataType"); break;
      case Base::UInt: out = builtin("UnsignedIntegerDataType"); break;
      case Base::Long: out = builtin("LongDataType"); break;
      case Base::ULong: out = builtin("UnsignedLongDataType"); break;
      case Base::LongLong: out = builtin("LongLongDataType"); break;
      case Base::ULongLong: out = builtin("UnsignedLongLongDataType"); break;
      case Base::Short: out = builtin("ShortDataType"); break;
      case Base::UShort: out = builtin("UnsignedShortDataType"); break;
      case Base::Char: out = builtin("CharDataType"); break;
      case Base::UChar: out = builtin("UnsignedCharDataType"); break;
      case Base::Double: out = builtin("DoubleDataType"); break;
      case Base::LongDouble: out = builtin("LongDoubleDataType"); break;
      case Base::WideChar: out = builtin("WideCharDataType"); break;
      case Base::Void: out = builtin("VoidDataType"); break;
      case Base::IntMax: out = typedef_named(a.base, "intmax_t", "LongLongDataType"); break;
      case Base::UIntMax: out = typedef_named(a.base, "uintmax_t", "UnsignedLongLongDataType"); break;
      case Base::Size: out = typedef_named(a.base, "size_t", integral_pointer(false)); break;
      case Base::PtrDiff: out = typedef_named(a.base, "ptrdiff_t", integral_pointer(true)); break;
    }
    for (int i = 0; i < a.pointers; ++i) out = edit::TypeSpec::pointer(std::move(out));
    return out;
  }

  /// A bookmark of the Analysis type, as its own step.
  Result<void> bookmark(Address at, std::string_view category, std::string_view comment) {
    return manager_.step("Set Bookmark", [&]() -> Result<void> { return manager_.editor().set_bookmark(at, "Analysis", category, comment); });
  }

  /// overrideFunctionCall, with initSignature, parseParameters and createParameters.
  Result<void> override_call(std::int64_t function, const CallData& call) {
    const bool output = call.name.find(kInput) == std::string::npos;
    auto arguments = variadic::format_arguments(call.format, output);
    if (!arguments) throw Thrown{arguments.error().message};
    std::optional<std::vector<ArgType>> types;
    if (*arguments) {
      if (output) {
        types = variadic::output_types(**arguments);
      } else {
        auto in = variadic::input_types(**arguments);
        if (!in) throw Thrown{in.error().message};
        types = std::move(*in);
      }
    }
    if (!types) return bookmark(call.at, "Unrecognized format string", "Format string could not be parsed: " + utf8_of(call.format));
    const Variadic& callee = variadic_.at(call.name);
    if (callee.params.size() + types->size() == 0) return {};
    // FunctionDefinitionDataType(name): no convention, no varargs, "param<n>" for every parameter.
    edit::FunctionEdit signature;
    signature.convention = "unknown";
    signature.result.type = spec_of(callee.result);
    const auto add = [&](edit::TypeSpec type) {
      edit::EditedVariable p;
      p.name = "param" + std::to_string(signature.params.size());
      p.type = std::move(type);
      signature.params.push_back(std::move(p));
    };
    for (const program::VarType& p : callee.params) add(spec_of(p));
    for (const ArgType& a : *types) add(spec_of(a));
    if (bookmarks_) {
      if (auto r = bookmark(call.at, "Function Signature Override", "Override for call to function " + call.name); !r) return r;
    }
    return manager_.step("Override Signature", [&]() -> Result<void> {
      auto written = manager_.editor().write_call_override(function, call.at, signature);
      // HighFunctionDBUtil.writeOverride's InvalidInputException: Msg.warn, and on to the next.
      if (!written && written.error().code == Errc::InvalidArgument) return {};
      return written;
    });
  }

  Manager& manager_;
  std::string_view analyzer_;
  listing::ListingModel& model_;
  const program::Program& program_;
  const program::DataTypeManager& types_;
  const program::DataSettings& settings_;
  const program::FunctionManager& functions_;
  const program::SymbolTable& symbols_;
  bool bookmarks_;
  std::optional<AddressSet> mapped_;
  std::map<Address, std::string> strings_;      ///< stringsByAddress: each one's representation
  std::map<std::string, Variadic> variadic_;    ///< namesToParameters and namesToReturn
  std::map<Base, edit::TypeSpec> typedefs_;     ///< the parser's intmax_t, uintmax_t, size_t, ptrdiff_t
};

/// FormatStringAnalyzer.
class VariadicSignatureOverride final : public Analyzer {
 public:
  VariadicSignatureOverride()
      : Analyzer(std::string(kName),
                 "Detects variadic function calls in the bodies of each function that intersect the current selection and parses their format string "
                 "arguments to infer the correct signatures. Currently, this analyzer only supports printf, scanf, and their variants (e.g., snprintf, "
                 "fscanf). If the current selection is empty, it searches through every function. Once the correct signatures are inferred, they are "
                 "overridden.",
                 AnalyzerType::FunctionSignatures) {
    set_one_time();
    set_priority(priority::kLow);
    set_default_enabled(true);
    add_option({std::string(kBookmarks), false,
                "Select this check box if you want this analyzer to create analysis bookmarks when items of interest are created/identified by the analyzer.",
                {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program&) const override { return true; }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (manager.decompiler().binary.empty()) return false;
    Run run(manager, name(), option_bool(kBookmarks));
    if (auto r = run.run(set); !r) return std::unexpected(r.error());
    return true;
  }
};

}  // namespace

void add_variadic_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<VariadicSignatureOverride>()); }

}  // namespace geryon::analysis
