#pragma once

// Go's symbol and type names as Ghidra 12.2 takes them apart (GoSymbolName, GoSymbolNameType):
// "pkg/path.(*Recv).Method", "pkg.Func[generics]", "type:.eq.T", a type's "[]*pkg.T". Strings are
// UTF-8; the characters the parse looks for are ASCII but for '·' (U+00B7) and '∕' (U+2215).

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::formats::golang {

/// GoSymbolNameType.
enum class SymbolNameType { Unknown, Func, MethodWrapper, AnonFunc, DeferWrapper, GoWrapper, DataType };

/// isClosure: an anonymous function, a defer or a go wrapper.
[[nodiscard]] bool is_closure(SymbolNameType t);
/// fromNameWithDashSuffix: "-fm" is a method wrapper, else a function.
[[nodiscard]] SymbolNameType name_type_from_dash_suffix(std::string_view name);
/// fromNameSuffix: "func1" an anonymous function, "deferwrap1", "gowrap1" (with an optional
/// ".N"); other letters and digits UNKNOWN, as is anything else.
[[nodiscard]] SymbolNameType name_type_from_suffix(std::optional<std::string_view> suffix);

/// GoSymbolName: a record of the parts, each null where Java's is.
struct SymbolName {
  std::optional<std::string> symbol_name, package_path, package_name, receiver, generics, base_name, prefix;
  std::optional<SymbolNameType> type;

  /// fixGolangSpecialSymbolnameChars: '·' to '.', '∕' to '/'.
  [[nodiscard]] static std::string fix_special_chars(std::string s);
  /// parseTypeName(s, packagePath): a leading run of "*[]0123456789." is the prefix; the package
  /// path is up to the last '/' before the first of " {([", and the last '.' before that splits
  /// off the package.
  [[nodiscard]] static SymbolName parse_type_name(std::string_view s, const std::optional<std::string>& package_path = std::nullopt);
  /// parse: a function or other symbol's name; one that can't be taken apart (a "go:" one, or
  /// one without a package) is kept whole, UNKNOWN.
  [[nodiscard]] static SymbolName parse(std::string_view s);
  /// fromPackagePath.
  [[nodiscard]] static SymbolName from_package_path(std::string_view package_path);

  [[nodiscard]] bool is_method() const { return receiver.has_value(); }
  [[nodiscard]] bool has_receiver() const { return receiver.has_value(); }
  [[nodiscard]] bool has_generics() const { return generics.has_value(); }
  [[nodiscard]] bool is_unparsed() const { return !package_path.has_value(); }
  [[nodiscard]] bool is_anon_type() const { return base_name && base_name->starts_with("struct { "); }
  /// getReceiverString: the receiver with its generics in brackets.
  [[nodiscard]] std::optional<std::string> receiver_string() const;
  [[nodiscard]] std::optional<std::string> receiver_string(const std::optional<std::string>& modified_generics) const;
  [[nodiscard]] SymbolName receiver_type_name() const;
  [[nodiscard]] SymbolName receiver_type_name(const std::optional<std::string>& modified_generics) const;
  /// getShapelessGenericsString: each generic part without "go.shape.", joined by ','.
  [[nodiscard]] std::optional<std::string> shapeless_generics() const;
  /// getGenericParts: the generics split on top-level commas.
  [[nodiscard]] std::vector<std::string> generic_parts() const;
  /// getStrippedSymbolString: "pkg.(recv).base" or "pkg.base"; the whole name where unparsed.
  [[nodiscard]] std::string stripped_symbol_string() const;
  /// asNonPtrReceiverSymbolName: "pkg.T.M" read as the method M of T; none without a '.'.
  [[nodiscard]] std::optional<SymbolName> as_non_ptr_receiver() const;
  /// isNonPtrReceiverCandidate: exactly one '.' in the base name.
  [[nodiscard]] bool is_non_ptr_receiver_candidate() const;
  /// asString (toString): the name it was made from. "null" where none.
  [[nodiscard]] const std::string& str() const;
  /// getBaseTypeName: the prefix (if any) and the base name.
  [[nodiscard]] std::string base_type_name() const;
  /// getTypePrefixSubKeyword: "eq" of a "type:.eq." prefix.
  [[nodiscard]] std::optional<std::string> type_prefix_sub_keyword() const;
  /// getTruncatedPackagePath.
  [[nodiscard]] std::optional<std::string> truncated_package_path() const;
};

/// splitNestedStringOn: on top-level `split` characters, brackets nesting; the whole string if
/// the brackets don't match.
[[nodiscard]] std::vector<std::string> split_nested(std::string_view s, char split);

}  // namespace geryon::formats::golang
