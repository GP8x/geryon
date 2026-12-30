#include "geryon/demangle/demangled.hh"

#include <algorithm>
#include <cctype>

#include "geryon/base/java_char.hh"

namespace geryon::demangle {

namespace {

/// StringUtils.isBlank: Character.isWhitespace throughout (U+2000 and U+001C too, which a Rust
/// name's $u escapes can make).
bool blank(std::string_view s) { return java_char::is_blank(s); }

std::string trimmed(std::string_view s) {
  while (!s.empty() && static_cast<unsigned char>(s.front()) <= ' ') s.remove_prefix(1);
  while (!s.empty() && static_cast<unsigned char>(s.back()) <= ' ') s.remove_suffix(1);
  return std::string(s);
}

std::string spaces_to_underscores(std::string s) {
  std::ranges::replace(s, ' ', '_');
  return s;
}

bool has_array_subscript(std::string_view name) {
  for (std::size_t i = name.find('['); i != std::string_view::npos; i = name.find('[', i + 1)) {
    std::size_t j = i + 1;
    while (j < name.size() && std::isdigit(static_cast<unsigned char>(name[j])) != 0) ++j;
    if (j < name.size() && name[j] == ']') return true;
  }
  return false;
}

void add_trailing(std::string& out, std::string_view word) {
  if (out.size() > 2) out += ' ';
  out += word;
}

}  // namespace

bool Node::is_var_args_last() const { return !parameters.empty() && parameters.back()->is_var_args; }

std::string Node::name() const {
  std::string own = safe_name.value_or("");
  if (!own.empty() || (kind != Kind::Variable && kind != Kind::Unknown)) return own;
  // These may have no name, and go by their type's or what they're shown as.
  if (kind == Kind::Variable && datatype != nullptr) return datatype->name();
  std::string shown = signature(true);
  if (shown.empty() && kind == Kind::Unknown) return "NO_NAME";
  std::ranges::replace_if(shown, [](char c) { return static_cast<unsigned char>(c) <= ' '; }, '_');
  return shown;
}

void Node::set_name(std::optional<std::string> name) {
  demangled_name = name;
  safe_name = name;
  if (is_type()) {
    if (!name || blank(*name)) throw ParseError("Name cannot be blank");
    safe_name = spaces_to_underscores(strip_signature_spaces(*name));
    return;
  }
  if (name) safe_name = spaces_to_underscores(trimmed(strip_signature_spaces(*name)));
  named_ok = !name || mangled != *name;
}

std::string Node::namespace_name() const {
  if (kind == Kind::Function) return name() + parameter_string();
  return name();
}

std::string Node::namespace_string() const {
  std::string out;
  if (ns != nullptr) out = ns->namespace_string() + "::";
  if (is_type()) {
    out += demangled_name.value_or("");
    if (has_template) out += template_text();
    return out;
  }
  return out + namespace_name();
}

std::string Node::parameter_string() const {
  std::string out = "(";
  for (std::size_t i = 0; i < parameters.size(); ++i) {
    if (i != 0) out += ',';
    out += parameters[i]->signature();
  }
  return out + ')';
}

std::string Node::template_text() const {
  std::string out = "<";
  for (std::size_t i = 0; i < template_parameters.size(); ++i) {
    if (i != 0) out += ',';
    out += template_parameters[i]->signature();
  }
  return out + '>';
}

std::string Node::pointer_signature(const std::optional<std::string>& name) const {
  const std::string_view type_string = kind == Kind::FunctionPointer ? "*" : (kind == Kind::FunctionReference ? "&" : "");
  std::string type;
  if (pointer_levels > 0 || is_reference()) {
    for (int i = 0; i < pointer_levels; ++i) type += type_string;
    if (lvalue_ref) {
      type += " &";
    } else if (rvalue_ref) {
      type += " &&";
    }
  }
  std::string inner = convention.value_or("");
  if (!blank(type)) {
    if (!blank(convention.value_or(""))) inner += ' ';
    inner += type;
  }
  if (modifier && !blank(*modifier) && !(*modifier == type_string && pointer_levels > 0)) {
    if (inner.size() > 2) inner += ' ';
    inner += *modifier;
  }
  if (pointer64) add_trailing(inner, "__ptr64");
  if (name) {
    if (!inner.empty() && inner.back() != ' ') inner += ' ';
    inner += *name;
  }
  std::string head;
  if (kind == Kind::FunctionIndirect) {
    head = inner;
  } else if (shows_as_pointer) {
    head = '(' + inner + ')';
  }
  head += '(';
  for (std::size_t i = 0; i < parameters.size(); ++i) {
    if (i != 0) head += ',';
    head += parameters[i]->signature();
  }
  head += ')';
  std::string out;
  if (return_type->is_function_definition()) {
    out = return_type->pointer_signature(head) + ' ';
  } else {
    out = return_type->signature() + ' ' + head;
  }
  if (is_const) add_trailing(out, "const");
  if (is_volatile) add_trailing(out, "volatile");
  if (trailing_unaligned) add_trailing(out, "__unaligned");
  if (trailing_pointer64) add_trailing(out, "__ptr64");
  if (trailing_restrict) add_trailing(out, "__restrict");
  return out;
}

std::string Node::signature(bool format) const {
  switch (kind) {
    case Kind::Type: return namespace_name();
    case Kind::NamespaceNode: return namespace_name();
    case Kind::FunctionPointer:
    case Kind::FunctionReference:
    case Kind::FunctionIndirect: return pointer_signature(std::nullopt);
    case Kind::Unknown: return original.value_or("null");
    case Kind::DataType: {
      std::string out;
      if (is_union) out += "union ";
      if (is_struct) out += "struct ";
      if (is_enum) {
        out += "enum ";
        if (enum_type && *enum_type != "int") out += *enum_type + ' ';
      }
      if (is_class) out += "class ";
      if (is_coclass) out += "coclass ";
      if (is_cointerface) out += "cointerface ";
      if (is_signed) out += "signed ";
      if (is_unsigned) out += "unsigned ";
      if (ns != nullptr) out += ns->namespace_string() + "::";
      out += demangled_name.value_or("");
      if (has_template) out += template_text();
      if (is_const) out += " const";
      if (is_volatile) out += " volatile";
      if (based_name) out += ' ' + *based_name;
      if (member_scope && !member_scope->empty()) out += ' ' + *member_scope + "::";
      if (unaligned) out += " __unaligned";
      if (pointer_levels >= 1) out += " *";
      if (lvalue_ref) {
        out += " &";
      } else if (rvalue_ref) {
        out += " &&";
      }
      if (pointer64) out += " __ptr64";
      if (restricted) out += " __restrict";
      for (int i = 1; i < pointer_levels; ++i) out += " *";
      if (array_dimensions > 0 && !has_array_subscript(name())) {
        for (int i = 0; i < array_dimensions; ++i) out += "[]";
      }
      return out;
    }
    case Kind::Function:
    case Kind::Lambda: {
      const bool function_pointer = return_type != nullptr && return_type->kind == Kind::FunctionPointer;
      const std::string shown_visibility = visibility && *visibility != "global" ? *visibility + ' ' : "";
      std::string out;
      if (!function_pointer) {
        if (special_prefix) out += *special_prefix + ' ';
        if (is_thunk) out += "[thunk]:";
        out += shown_visibility;
        if (is_virtual) out += "virtual ";
        if (is_static) out += "static ";
        if (!is_type_cast && return_type != nullptr) out += return_type->signature() + ' ';
      }
      if (convention) out += *convention + ' ';
      if (ns != nullptr) out += ns->namespace_string() + "::";
      out += demangled_name.value_or("null");
      if (is_type_cast && return_type != nullptr) out += ' ' + return_type->signature() + ' ';
      if (has_template) out += template_text();
      if (kind == Kind::Function) {
        out += '(';
        const std::size_t pad = format ? out.size() : 0;
        if (parameters.empty()) out += "void";
        for (std::size_t i = 0; i < parameters.size(); ++i) {
          out += parameters[i]->signature();
          if (i + 1 < parameters.size()) {
            out += ',';
            if (format) out += '\n';
            out.append(pad, ' ');
          }
        }
        out += ')';
      }
      if (function_pointer) {
        const std::string partial = return_type->pointer_signature(out);
        out.clear();
        if (special_prefix) out += *special_prefix + ' ';
        out += shown_visibility;
        if (is_virtual) out += "virtual ";
        out += partial;
      }
      if (trailing_const) add_trailing(out, "const");
      if (trailing_volatile) add_trailing(out, "volatile");
      if (trailing_unaligned) add_trailing(out, "__unaligned");
      if (trailing_pointer64) add_trailing(out, "__ptr64");
      if (trailing_restrict) add_trailing(out, "__restrict");
      if (throw_attribute) add_trailing(out, *throw_attribute);
      return out;
    }
    case Kind::Variable: {
      std::string out;
      if (special_prefix) out += *special_prefix + ' ';
      if (visibility && *visibility != "global") out += *visibility + ' ';
      if (is_static) out += "static ";
      if (is_virtual) out += "virtual ";
      std::string type, spacer;
      const bool definition = datatype != nullptr && datatype->is_function_definition();
      if (datatype != nullptr && !definition) {
        type += datatype->signature();
        spacer = " ";
      }
      const auto word = [&](std::string_view text) {
        type += spacer;
        type += text;
        spacer = " ";
      };
      if (is_const) word("const");
      if (is_volatile) word("volatile");
      if (based_name) word(*based_name);
      if (member_scope && !member_scope->empty()) word(*member_scope + "::");
      if (unaligned) word("__unaligned");
      if (pointer64) word("__ptr64");
      if (restricted) word("__restrict");
      const std::string n = demangled_name.value_or("");
      if (ns != nullptr) {
        type += spacer + ns->namespace_string();
        spacer.clear();
        if (!blank(n)) type += "::";
      }
      if (!blank(n)) type += spacer + name();
      if (definition) return out + datatype->pointer_signature(type);
      return out + type;
    }
    case Kind::AddressTable: {
      std::string out;
      if (special_prefix) out += *special_prefix + ' ';
      const std::string space = ns->namespace_string();
      out += space;
      if (!space.ends_with("::")) out += "::";
      return out + demangled_name.value_or("");
    }
    case Kind::String: return special_prefix.value_or("") + text;
    case Kind::Label: return name();
    case Kind::Thunk: return signature_prefix.value_or("thunk ") + thunked->signature(format);
  }
  return {};
}

std::string Node::plate_comment() const {
  if (original) return *original;
  return backup_comment ? *backup_comment : signature(true);
}

NodePtr make_node(Kind kind, std::string_view mangled, std::optional<std::string> original, std::optional<std::string> name) {
  auto node = std::make_shared<Node>();
  node->kind = kind;
  node->mangled = std::string(mangled);
  node->raw_demangled = original.value_or("");
  node->original = std::move(original);
  if (node->is_function_definition()) {
    // Ghidra numbers these, and nothing ever finds one by that name.
    node->set_name("FuncDef");
    if (kind == Kind::FunctionPointer) node->pointer_levels = 1;
    return node;
  }
  if (kind != Kind::Thunk) node->set_name(std::move(name));
  return node;
}

std::string strip_signature_spaces(std::string_view text) {
  std::string first;
  first.reserve(text.size());
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == ' ' && i + 1 < text.size() && (text[i + 1] == '*' || text[i + 1] == '&' || text[i + 1] == ')')) continue;
    first += text[i];
  }
  std::string out;
  out.reserve(first.size());
  for (std::size_t i = 0; i < first.size(); ++i) {
    out += first[i];
    if ((first[i] == '(' || first[i] == ',') && i + 1 < first.size() && first[i + 1] == ' ') ++i;
  }
  return out;
}

std::vector<std::string> parse_symbol_path(std::string_view name, bool ignore_leader_parens) {
  if (blank(name)) throw ParseError("Pathname cannot be empty!");
  if ((ignore_leader_parens && name.starts_with('(')) || name.find("::") == std::string_view::npos) return {std::string(name)};
  std::vector<std::string> out;
  int templates = 0, parens = 0;
  std::size_t start = 0;
  const auto delimiter = [&](std::size_t i) { return name[i] == ':' && i + 1 != name.size() && name[i + 1] == ':'; };
  for (std::size_t i = 0; i < name.size(); ++i) {
    if (delimiter(i)) {
      if (templates == 0 && parens == 0 && i > start) {
        out.emplace_back(name.substr(start, i - start));
        start = i + 2;
        ++i;
      }
    } else if (name[i] == '<') {
      ++templates;
    } else if (name[i] == '>') {
      --templates;
    } else if (name[i] == '(') {
      ++parens;
    } else if (name[i] == ')') {
      --parens;
    }
  }
  if (templates != 0 || parens != 0) {
    start = 0;
    out.clear();
    for (std::size_t i = 0; i < name.size(); ++i) {
      if (delimiter(i) && i > start) {
        out.emplace_back(name.substr(start, i - start));
        start = i + 2;
        ++i;
      }
    }
  }
  out.emplace_back(name.substr(start));
  return out;
}

}  // namespace geryon::demangle
