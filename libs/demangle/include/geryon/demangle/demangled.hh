#pragma once

#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace geryon::demangle {

struct Node;
using NodePtr = std::shared_ptr<Node>;

/// Which of Ghidra's Demangled classes a Node is.
enum class Kind {
  Type,
  DataType,
  FunctionPointer,
  FunctionReference,
  FunctionIndirect,
  Function,
  Lambda,
  Variable,
  AddressTable,
  String,
  Label,
  Thunk,
  NamespaceNode,
  Unknown
};

/// What the demanglers build (the Demangled classes). One struct holds what any of them
/// has, as they differ more in how they're applied, which is the analyzer's business, than in
/// what they hold.
struct Node {
  Kind kind;
  std::string mangled;
  std::optional<std::string> original;  ///< the demangled text it came from
  std::string raw_demangled;            ///< that text before any simplifying
  std::optional<std::string> demangled_name, safe_name;
  bool named_ok = false;  ///< demangledNameSuccessfully
  NodePtr ns;
  std::optional<std::string> special_prefix, backup_comment;
  bool is_const = false, is_volatile = false, is_static = false, is_virtual = false;
  bool primary = true;
  bool is_thunk = false, pointer64 = false, restricted = false, unaligned = false;
  std::optional<std::string> visibility, based_name, member_scope;
  NodePtr datatype;  ///< a variable's

  // Functions and function pointers.
  NodePtr return_type;
  std::optional<std::string> convention;
  std::vector<NodePtr> parameters;
  bool overloaded_operator = false;
  bool has_template = false;
  bool is_type_cast = false;
  bool trailing_const = false, trailing_volatile = false, trailing_pointer64 = false, trailing_unaligned = false, trailing_restrict = false;
  std::optional<std::string> throw_attribute, modifier;
  /// signatureSourceType, which is ANALYSIS unless one of these says otherwise.
  bool signature_source_default = false, signature_source_imported = false;
  std::vector<NodePtr> template_parameters;

  // Data types.
  int array_dimensions = 0, pointer_levels = 0;
  bool is_class = false, is_enum = false, is_struct = false, is_union = false, is_unsigned = false, is_var_args = false;
  bool is_signed = false, is_coclass = false, is_cointerface = false;
  std::optional<std::string> enum_type;
  bool lvalue_ref = false, rvalue_ref = false;
  bool shows_as_pointer = true;  ///< a function pointer's parens

  // Address tables and strings.
  bool calculate_length = false;
  int length = -1;
  std::string text;
  bool unicode = false;

  // Thunks.
  NodePtr thunked;
  std::optional<std::string> signature_prefix;
  bool covariant_return = false;

  [[nodiscard]] bool is_function() const { return kind == Kind::Function || kind == Kind::Lambda; }
  [[nodiscard]] bool is_function_definition() const {
    return kind == Kind::FunctionPointer || kind == Kind::FunctionReference || kind == Kind::FunctionIndirect;
  }
  [[nodiscard]] bool is_type() const {
    return kind == Kind::Type || kind == Kind::DataType || kind == Kind::NamespaceNode || is_function_definition();
  }
  [[nodiscard]] bool is_reference() const { return lvalue_ref || rvalue_ref; }
  [[nodiscard]] bool is_void() const { return name() == "void"; }
  [[nodiscard]] bool is_var_args_last() const;

  /// getName: the name symbols can have.
  [[nodiscard]] std::string name() const;
  /// setName. A type mustn't have a blank name.
  void set_name(std::optional<std::string> name);
  /// getNamespaceName: what this calls itself when it's a namespace.
  [[nodiscard]] std::string namespace_name() const;
  /// getNamespaceString: the same with the namespaces above it.
  [[nodiscard]] std::string namespace_string() const;
  /// getSignature(format).
  [[nodiscard]] std::string signature(bool format = false) const;
  /// getParameterString.
  [[nodiscard]] std::string parameter_string() const;
  /// A function pointer's toSignature.
  [[nodiscard]] std::string pointer_signature(const std::optional<std::string>& name) const;
  /// DemangledTemplate.toTemplate.
  [[nodiscard]] std::string template_text() const;
  /// generatePlateComment.
  [[nodiscard]] std::string plate_comment() const;
};

/// What Java's unchecked exceptions end up as: the symbol isn't demangled, and the name is why.
struct ParseError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

[[nodiscard]] NodePtr make_node(Kind kind, std::string_view mangled, std::optional<std::string> original,
                                std::optional<std::string> name);

/// DemanglerUtil.stripSuperfluousSignatureSpaces.
[[nodiscard]] std::string strip_signature_spaces(std::string_view text);
/// SymbolPathParser.parse(name, ignoreLeaderParens): with the flag, a name starting with '(' isn't
/// split.
[[nodiscard]] std::vector<std::string> parse_symbol_path(std::string_view name, bool ignore_leader_parens = false);

}  // namespace geryon::demangle
