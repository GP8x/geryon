// SymbolTableXmlMgr: SYMBOL_TABLE's symbols, each made as processSymbol makes it: its scope
// (the function holding it, or a namespace path made as NamespaceUtils makes one), the symbol
// there or the preferred label made, then primary and its source. Local symbols and default
// function names wait for the second pass, when the functions are there.

#include <algorithm>
#include <cstdio>

#include "sections.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;
using SymbolInfo = ProgramSink::SymbolInfo;
using NamespaceInfo = ProgramSink::NamespaceInfo;

constexpr std::string_view kIllegalArgument = "java.lang.IllegalArgumentException";
constexpr std::string_view kInvalidInput = "ghidra.util.exception.InvalidInputException";

JavaError error(std::string_view type, std::string message) { return JavaError(std::string(type), std::move(message)); }

/// SourceType.valueOf, and its name in the change set's ops.
std::optional<std::string> source_op_name(const std::string& java) {
  if (java == "DEFAULT") return "default";
  if (java == "ANALYSIS") return "analysis";
  if (java == "AI") return "ai";
  if (java == "IMPORTED") return "imported";
  if (java == "USER_DEFINED") return "user";
  return std::nullopt;
}

/// What SymbolManager throws, by what the editor said: validateName's and validateNamespace's are
/// InvalidInputExceptions, the rest IllegalArgumentExceptions.
JavaError op_error(const Error& e) {
  const std::string& m = e.message;
  const bool invalid = m.starts_with("Symbol name") || m.ends_with("is a reserved Library name") || m.starts_with("Invalid parent namespace");
  return error(invalid ? kInvalidInput : kIllegalArgument, m);
}

Value apply(Context& ctx, std::string op, Value::Object fields) {
  auto r = ctx.try_apply(std::move(op), std::move(fields));
  if (!r) throw op_error(r.error());
  return std::move(*r);
}

struct Pass {
  Context& ctx;
  bool second = false;
  bool overwrite_primary = true;
  bool second_needed = false;

  /// NamespaceUtils.createNamespaceHierarchy: each part found (a namespace, class or library of
  /// that name) or made, with the symbol's source.
  NamespaceInfo hierarchy(const std::string& path, const std::string& source) {
    std::vector<std::string> parts = symbol_path(path);
    if (parts.size() > 1 && equals_ignore_case(parts.front(), "Global")) parts.erase(parts.begin());
    NamespaceInfo at{0, "Global"};
    for (const std::string& part : parts) {
      if (const auto found = ctx.sink.namespace_named(at.id, part)) {
        at = {*found, part};
        continue;
      }
      if (source == "DEFAULT") throw error(kIllegalArgument, "Can't set source to DEFAULT for symbol '" + part + "' since it is a Namespace symbol type.");
      const Value made = apply(ctx, "create_namespace", {{"name", Value::text(part)}, {"parent_id", Value::integer(at.id)}, {"source", Value::text(*source_op_name(source))}});
      at = {made.as_int().value_or(0), part};
    }
    return at;
  }

  /// SymbolTable.getPrimarySymbol: a memory address's primary, an external one's first symbol.
  std::optional<SymbolInfo> primary(const XmlAddress& at) {
    const AddressValue a{at.space->name, at.offset};
    if (at.space->is_memory()) return ctx.sink.primary_symbol(a);
    if (at.space->type == program::SpaceType::External) {
      auto here = ctx.sink.symbols_at(a);
      if (!here.empty()) return here.front();
    }
    return std::nullopt;
  }

  /// SymbolTable.getSymbol(name, address, namespace).
  std::optional<SymbolInfo> symbol(const XmlAddress& at, const std::string& name, std::int64_t scope) {
    for (const SymbolInfo& s : ctx.sink.symbols_at({at.space->name, at.offset})) {
      if (s.name == name && s.parent == scope) return s;
    }
    return std::nullopt;
  }

  /// SymbolUtilities.createPreferredLabelOrFunctionSymbol: none where a global label would only
  /// repeat a name the address has in another namespace.
  std::optional<SymbolInfo> create_preferred(const XmlAddress& at, const NamespaceInfo& scope, const std::string& name, const std::string& source) {
    if (!at.space->is_memory()) throw error(kIllegalArgument, "expected memory address");
    if (auto s = symbol(at, name, scope.id)) return s;
    if (scope.id == 0) {
      for (const SymbolInfo& s : ctx.sink.symbols_at({at.space->name, at.offset})) {
        if (s.name == name) return std::nullopt;
      }
    } else if (auto global = symbol(at, name, 0)) {
      // The global one of the name moves into the scope (Symbol.setNamespace).
      apply(ctx, "move", {{"address", Value::text(at.item())}, {"name", Value::text(name)}, {"namespace_id", Value::integer(0)}, {"to_namespace_id", Value::integer(scope.id)}});
      global->parent = scope.id;
      return global;
    }
    // SymbolTable.createLabel.
    if (source == "DEFAULT") throw error(kIllegalArgument, "Can't set source to DEFAULT for symbol '" + name + "' since it is a Label symbol type.");
    const Value made = apply(ctx, "create_label", {{"address", Value::text(at.item())}, {"name", Value::text(name)}, {"namespace_id", Value::integer(scope.id)},
                                                    {"source", Value::text(*source_op_name(source))}});
    SymbolInfo s;
    s.id = made.as_int().value_or(0);
    s.name = name;
    s.source = source;
    s.parent = scope.id;
    return s;
  }

  /// Pass 2's thunk_ names: the function there made a thunk of the one function of the rest of
  /// the name, if it isn't one already.
  bool thunk(const XmlAddress& at, const std::optional<SymbolInfo>& s, const std::string& name) {
    if (!s || !s->function) {
      ctx.log.append("Thunk symbol ignored at non-function location: " + at.str());
      return false;
    }
    const AddressValue a{at.space->name, at.offset};
    if (ctx.sink.function_at(a).value_or(false)) return true;
    const std::string thunked = name.substr(6);
    const auto found = ctx.sink.global_symbols_named(thunked);
    if (found.empty()) ctx.log.append(thunked + " symbol not found!");
    if (found.size() > 1) ctx.log.append("Multiple " + thunked + " symbols found!");
    if (found.size() != 1 || !found.front().symbol.function) {
      ctx.log.append("Failed to establish thunk function for function at: " + at.str());
      return false;
    }
    if (at.space->type == program::SpaceType::External) throw error("java.lang.UnsupportedOperationException", "External functions may not be a thunk");
    const AddressValue& to = found.front().at;
    if (to == a) throw error(kIllegalArgument, "Cannot create a thunk function which results in loop to itself");
    char hex[24];
    std::snprintf(hex, sizeof hex, "%llx", static_cast<unsigned long long>(to.offset));
    apply(ctx, "function_thunk", {{"entry", Value::text(at.item())}, {"to", Value::text(to.space + ":" + hex)}});
    return true;
  }

  void process(const Event& e) {
    const std::string* type = e.attribute("TYPE");
    const bool local = type != nullptr && equals_ignore_case(*type, "local");
    const std::string* name = e.attribute("NAME");
    const bool default_function = name != nullptr && (name->starts_with("FUN_") || name->starts_with("thunk_"));
    if (local || default_function) {
      if (!second) {
        second_needed = true;
        return;
      }
    } else if (second) {
      return;
    }
    const std::string* address = e.attribute("ADDRESS");
    std::optional<std::string> ns;
    if (const std::string* given = e.attribute("NAMESPACE")) ns = given->ends_with("::") ? given->substr(0, given->size() - 2) : *given;
    const std::string* primary_text = e.attribute("PRIMARY");
    const bool is_primary = primary_text == nullptr || equals_ignore_case(*primary_text, "y");
    std::string source = "USER_DEFINED";
    if (const std::string* given = e.attribute("SOURCE_TYPE")) {
      if (source_op_name(*given)) {
        source = *given;
      } else {
        ctx.log.append("Unknown SourceType: " + *given);
      }
    }
    const auto at = ctx.addresses.parse(address);
    if (!at) throw error("ghidra.util.xml.XmlAttributeException", "Incompatible Symbol Address: " + (address != nullptr ? *address : "null"));
    if (name == nullptr) throw error("ghidra.util.xml.XmlAttributeException", "Missing required symbol name for address: " + (address != nullptr ? *address : "null"));

    // SymbolTable.getNamespace: the function holding a memory address (else global), the parent
    // of another's primary symbol (else none).
    std::optional<NamespaceInfo> local_ns;
    if (at->space->is_memory()) {
      local_ns = ctx.sink.function_containing({at->space->name, at->offset}).value_or(NamespaceInfo{0, "Global"});
    } else if (const auto p = primary(*at)) {
      local_ns = NamespaceInfo{p->parent, ""};
      if (p->parent == 0) local_ns->name = "Global";
    }
    std::optional<NamespaceInfo> scope = NamespaceInfo{0, "Global"};
    if (local) {
      scope = local_ns;
    } else if (local_ns && ns && equals_ignore_case(local_ns->name, *ns)) {
      scope = local_ns;
    } else if (ns && !ns->empty()) {
      scope = hierarchy(*ns, source);
    }

    std::optional<SymbolInfo> s = primary(*at);
    if (name->starts_with("thunk_")) {
      if (!thunk(*at, s, *name)) return;
    } else if (s && !(s->name == *name && (!scope || scope->id != s->parent))) {
      if (!scope) throw error("java.lang.NullPointerException", "Cannot invoke \"Object.equals(Object)\" because \"scope\" is null");
      s = symbol(*at, *name, scope->id);
    }
    if (!s) s = create_preferred(*at, scope.value_or(NamespaceInfo{0, "Global"}), *name, source);

    if (is_primary && overwrite_primary) {
      if (!s) throw error("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.symbol.Symbol.setPrimary()\" because \"s\" is null");
      apply(ctx, "set_primary", {{"address", Value::text(at->item())}, {"name", Value::text(s->name)}, {"namespace_id", Value::integer(s->parent)}});
    }
    if (source != "DEFAULT") {
      if (!s) {
        throw error("java.lang.NullPointerException",
                    "Cannot invoke \"ghidra.program.model.symbol.Symbol.setSource(ghidra.program.model.symbol.SourceType)\" because \"s\" is null");
      }
      if (s->source != source) {
        apply(ctx, "symbol_source", {{"address", Value::text(at->item())}, {"name", Value::text(s->name)}, {"namespace_id", Value::integer(s->parent)},
                                     {"source", Value::text(*source_op_name(source))}});
      }
    }
  }

  void read() {
    PullParser& parser = *ctx.parser;
    const Event& table = parser.start({"SYMBOL_TABLE"});
    while (true) {
      const Event* next = parser.peek();
      if (next == nullptr) {
        throw error("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.isStart()\" because the return value of \"ghidra.xml.XmlPullParser.peek()\" is null");
      }
      if (!next->start) break;
      const Event& e = parser.start({"SYMBOL"});
      try {
        process(e);
      } catch (const JavaError& ex) {
        ctx.log.append_exception(ex);
      }
      (void)parser.end(e);
    }
    (void)parser.end(table);
  }
};

}  // namespace

/// SymbolPathParser.parse: "::" splits only outside <> and (), and never where the part before it
/// would be empty; with brackets that don't close, split again ignoring them.
std::vector<std::string> symbol_path(const std::string& path) {
  if (std::ranges::all_of(path, [](char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; })) {
    throw error(kIllegalArgument, "Pathname cannot be empty!");
  }
  if (path.starts_with("(") || path.find("::") == std::string::npos) return {path};
  const auto split = [&](bool brackets) {
    std::vector<std::string> out;
    std::string part;
    int angle = 0, round = 0;
    for (std::size_t i = 0; i < path.size(); ++i) {
      const char c = path[i];
      if (brackets) {
        if (c == '<') ++angle;
        if (c == '>') --angle;
        if (c == '(') ++round;
        if (c == ')') --round;
      }
      if (c == ':' && i + 1 < path.size() && path[i + 1] == ':' && angle == 0 && round == 0 && !part.empty()) {
        out.push_back(part);
        part.clear();
        ++i;
        continue;
      }
      part += c;
    }
    out.push_back(part);
    return std::pair(out, angle != 0 || round != 0);
  };
  auto [parts, unbalanced] = split(true);
  if (unbalanced) parts = split(false).first;
  return parts;
}

bool read_symbols(Context& ctx) {
  Pass pass{ctx, false, !ctx.options.add_to || ctx.options.overwrite_symbols};
  pass.read();
  return pass.second_needed;
}

void read_symbols_pass2(Context& ctx) {
  Pass pass{ctx, true, !ctx.options.add_to || ctx.options.overwrite_symbols};
  pass.read();
}

}  // namespace geryon::loaders::xml
