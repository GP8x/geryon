// FunctionsXmlMgr: FUNCTIONS' functions, each made as CreateFunctionCmd makes one with the
// body given, then named, commented, its frame and variables set; then FunctionPurgeAnalysisCmd and
// NewFunctionStackAnalysisCmd over them all. A TYPEINFO_CMT's signature, CParser's, takes the place
// of the return type and parameters given (ApplyFunctionSignatureCmd).

#include <array>
#include <cstdio>

#include "../items.hh"
#include "sections.hh"
#include "xml_types.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

JavaError error(std::string_view type, std::string message) { return JavaError(std::string(type), std::move(message)); }

const Event& peek(PullParser& parser) {
  const Event* e = parser.peek();
  if (e == nullptr) throw error("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because the return value of \"ghidra.xml.XmlPullParser.peek()\" is null");
  return *e;
}

/// getElementText: X's text if X is next (by name only), consuming its start and what follows.
std::optional<std::string> element_text(PullParser& parser, std::string_view name) {
  if (peek(parser).name != name) return std::nullopt;
  (void)parser.next();
  const Event* end = parser.next();
  if (end == nullptr) return std::nullopt;
  return end->start ? std::optional<std::string>() : std::optional(end->text);
}

/// FunctionsXmlMgr.findDataType: DEFAULT without a DATATYPE.
std::optional<TypeRef> function_type(Context& ctx, const Event& e) {
  const std::string* name = e.attribute("DATATYPE");
  if (name == nullptr) {
    const std::string undefined = "undefined";
    return parse_data_type(ctx, &undefined, "/", -1);
  }
  const std::string category = category_path(e.attribute("DATATYPE_NAMESPACE"));
  const int size = e.has("SIZE") ? parse_int(e.attribute("SIZE")) : -1;
  return parse_data_type(ctx, name, category, size);
}

/// Undefined.getUndefinedDataType(size).
std::string undefined_of(int size) {
  if (size < 1) return "undefined";
  if (size <= 8) return "undefined" + std::to_string(size);
  return "undefined1[" + std::to_string(size) + "]";
}

/// SymbolUtilities.isReservedDynamicLabelName: a default prefix, then an address.
bool reserved(Context& ctx, const std::string& name) {
  static constexpr std::array<std::string_view, 7> kPrefixes{"SUB_", "LAB_", "DAT_", "UNK_", "EXT_", "FUN_", "OFF_"};
  std::optional<std::string> prefix;
  for (const std::string_view p : kPrefixes) {
    if (name.starts_with(p)) prefix = std::string(p);
  }
  if (!prefix) {
    for (const compat::BuiltinType& b : ctx.request.environment.profile.builtins) {
      if (b.label_prefix.empty()) continue;
      const std::string p = std::string(b.label_prefix) + "_";
      if (name.starts_with(p) && (!prefix || p.size() > prefix->size())) prefix = p;
    }
  }
  if (!prefix || name.size() < prefix->size() + 1) return false;
  std::string rest = name.substr(prefix->size());
  // A segmented address is written with an underscore for its colon.
  if (const std::size_t u = rest.find('_'); u != std::string::npos) rest[u] = ':';
  return ctx.addresses.get(rest).has_value();
}

std::string hex(std::int64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

struct Variable {
  Value::Object fields;
  std::string name;
  std::int64_t offset = 0;
};

struct Reader {
  Context& ctx;
  bool overwrite = true;
  Value::List entries;

  /// readStackVariables: each STACK_VAR a parameter or a local by its offset.
  void stack_variables(std::vector<Variable>& locals, std::vector<Variable>& params) {
    PullParser& parser = *ctx.parser;
    while (peek(parser).name == "STACK_VAR") {
      const Event& e = *parser.next();
      const std::string* offset_text = e.attribute("STACK_PTR_OFFSET");
      if (offset_text == nullptr) offset_text = e.attribute("OFFSET");
      const std::int64_t offset = offset_text == nullptr ? 0 : parse_int(offset_text);
      int size = 1;
      if (offset_text != nullptr) size = parse_int(e.attribute("SIZE"));
      const bool param = ctx.sink.is_parameter_offset(offset);
      const std::optional<TypeRef> found = function_type(ctx, e);
      const std::string type = found ? found->text : undefined_of(size);
      const std::string* name = e.attribute("NAME");
      try {
        const std::optional<std::string> comment = element_text(parser, "REGULAR_CMT");
        if (found && found->length == 0 && found->name == "void") {
          throw error("ghidra.util.exception.InvalidInputException", "The void type is not permitted - allowed for function return use only");
        }
        if (found && found->dynamic) throw error("ghidra.util.exception.InvalidInputException", "Dynamic and Factory data types are not permitted: " + found->name);
        if (found && found->length <= 0) throw error("java.lang.IllegalArgumentException", "Unsupported data type length (" + std::to_string(found->length) + "): " + found->name);
        const int length = found ? found->length : std::max(size, 1);
        if (offset < 0 && -offset < length) {
          throw error("ghidra.util.exception.InvalidInputException",
                      "Data type does not fit within stack frame constraints (stack offset=" + std::to_string(offset) + ", size=" + std::to_string(length));
        }
        Variable v;
        v.offset = offset;
        v.name = name != nullptr ? *name : "";
        if (name != nullptr) v.fields.emplace_back("name", Value::text(*name));
        v.fields.emplace_back("type", Value::text(type));
        v.fields.emplace_back("stack", Value::integer(offset));
        if (comment) v.fields.emplace_back("comment", Value::text(*comment));
        (param ? params : locals).push_back(std::move(v));
      } catch (const JavaError& ex) {
        if (ex.type != "ghidra.util.exception.InvalidInputException") throw;
        ctx.log.append_exception(ex);
      }
      (void)element_text(parser, "REPEATABLE_CMT");
      (void)parser.next();
    }
  }

  /// readRegisterVars.
  void register_variables(std::vector<Variable>& out) {
    PullParser& parser = *ctx.parser;
    while (peek(parser).name == "REGISTER_VAR") {
      const Event& e = *parser.next();
      try {
        const std::string* name = e.attribute("NAME");
        const std::string* reg_name = e.attribute("REGISTER");
        std::optional<TypeRef> dt = function_type(ctx, e);
        const std::optional<std::string> comment = element_text(parser, "REGULAR_CMT");
        const program::Register* reg = reg_name != nullptr ? ctx.language.registers().find(*reg_name) : nullptr;
        if (dt && reg == nullptr) throw error("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.lang.Register.getMinimumByteSize()\" because \"reg\" is null");
        if (dt && dt->length > reg->min_bytes()) {
          const std::string* given = e.attribute("DATATYPE");
          ctx.log.append("Data type [" + (given != nullptr ? *given : "null") + "] too large for register [" + *reg_name + "]");
          dt.reset();
        }
        Variable v;
        v.name = name != nullptr ? *name : "";
        if (name != nullptr) v.fields.emplace_back("name", Value::text(*name));
        v.fields.emplace_back("type", Value::text(dt ? dt->text : reg != nullptr ? undefined_of(reg->min_bytes()) : "undefined1"));
        if (reg != nullptr) v.fields.emplace_back("register", Value::text(reg->name));
        if (comment) v.fields.emplace_back("comment", Value::text(*comment));
        out.push_back(std::move(v));
      } catch (const JavaError& ex) {
        if (ex.type != "ghidra.util.exception.InvalidInputException" && ex.type != "java.lang.IllegalArgumentException") throw;
        ctx.log.append_exception(ex);
      }
      (void)parser.next();
    }
  }

  void function(const Event& fe, const XmlAddress& entry) {
    PullParser& parser = *ctx.parser;
    const std::string at = entry.item();
    std::optional<std::string> name;
    if (const std::string* raw = fe.attribute("NAME")) {
      std::vector<std::string> parts = symbol_path(*raw);
      if (parts.size() > 1 && equals_ignore_case(parts.front(), "Global")) parts.erase(parts.begin());
      name = parts.back();
    }
    if (fe.has("LIBRARY_FUNCTION") && parse_boolean(fe.attribute("LIBRARY_FUNCTION"))) {
      ctx.apply("bookmark", {{"address", Value::text(at)}, {"type", Value::text("IMPORTED")}, {"category", Value::text("Library Identification")},
                             {"comment", Value::text("Library function")}});
    }
    // readReturnType.
    std::optional<TypeRef> return_type;
    if (peek(parser).name == "RETURN_TYPE") {
      const Event& el = *parser.next();
      return_type = function_type(ctx, el);
      if (!return_type) {
        const std::string* given = el.attribute("DATATYPE");
        ctx.log.append("Unable to locate return type [" + (given != nullptr ? *given : "null") + "] for function [" + name.value_or("null") + "]");
      }
      (void)parser.next();
    }
    // readAddressRange.
    Value::List body;
    while (peek(parser).name == "ADDRESS_RANGE") {
      const Event& el = *parser.next();
      const std::string* s = el.attribute("START");
      const std::string* t = el.attribute("END");
      const auto a = ctx.addresses.parse(s), b = ctx.addresses.parse(t);
      if (!a || !b) {
        (void)parser.next();
        throw error("ghidra.program.model.address.AddressFormatException",
                    "Incompatible Function Address Range: [" + (s != nullptr ? *s : "null") + "," + (t != nullptr ? *t : "null") + "]");
      }
      if (a->space != b->space || a->offset > b->offset) {
        (void)parser.next();
        throw error("java.lang.IllegalArgumentException", a->space != b->space ? "Start and end addresses must be in same address space!  Start " + a->str() + "   end = " + b->str()
                                                                               : "Start address must be less than or equal to end address:  Start " + a->str() + "   end = " + b->str());
      }
      body.push_back(Value::object({{"address", Value::text(a->item())}, {"end", Value::text(b->item())}}));
      (void)parser.next();
    }
    // CreateFunctionCmd: its failure is the application log's only.
    auto made = ctx.try_apply("function_create_body", {{"entry", Value::text(at)}, {"body", Value::list(std::move(body))}});
    if (!made) {
      (void)parser.discard_subtree(fe);
      return;
    }
    const bool exists = made->as_int().has_value();
    const auto npe = [&](const char* call) {
      return error("java.lang.NullPointerException", std::string("Cannot invoke \"ghidra.program.model.listing.Function.") + call + "\" because \"func\" is null");
    };
    // Its name, in Global (getFunctionNamespaceAt finds no namespace a path names).
    if (name && !reserved(ctx, *name)) {
      if (!exists) throw npe("getSymbol()");
      if (const auto symbol = ctx.sink.primary_symbol({entry.space->name, entry.offset}); symbol && symbol->function) {
        if (symbol->name != *name || symbol->parent != 0) {
          auto r = ctx.try_apply("symbol_rename_move", {{"address", Value::text(at)}, {"name", Value::text(symbol->name)}, {"id", Value::integer(symbol->id)},
                                                        {"new_name", Value::text(*name)}, {"to_namespace_id", Value::integer(0)}, {"source", Value::text("user")}});
          if (!r && r.error().message.find("already exists") == std::string::npos) throw error("ghidra.util.exception.InvalidInputException", r.error().message);
        }
      }
    }
    if (!exists) throw npe("setComment(String)");
    // Function.setComment and setRepeatableComment: none clears.
    const auto comment = [&](const char* kind, const std::optional<std::string>& text) {
      ctx.apply("comment", {{"address", Value::text(at)}, {"kind", Value::text(kind)}, {"text", text ? Value::text(*text) : Value{}}});
    };
    comment("PLATE", element_text(parser, "REGULAR_CMT"));
    comment("REPEATABLE", element_text(parser, "REPEATABLE_CMT"));
    const std::optional<std::string> type_info = element_text(parser, "TYPEINFO_CMT");
    std::vector<Variable> locals, params, registers;
    // readStackFrame.
    if (peek(parser).name == "STACK_FRAME") {
      const Event& el = *parser.next();
      if (el.has("LOCAL_VAR_SIZE")) {
        const std::int32_t size = parse_int(el.attribute("LOCAL_VAR_SIZE"));
        if (size < 0) throw error("java.lang.IllegalArgumentException", "invalid local size: " + std::to_string(size));
        ctx.apply("function_frame", {{"entry", Value::text(at)}, {"local_size", Value::integer(size)}});
      }
      if (el.has("RETURN_ADDR_SIZE")) ctx.apply("function_frame", {{"entry", Value::text(at)}, {"return_offset", Value::integer(parse_int(el.attribute("RETURN_ADDR_SIZE")))}});
      if (el.has("BYTES_PURGED")) ctx.apply("function_purge", {{"entry", Value::text(at)}, {"purge", Value::integer(parse_int(el.attribute("BYTES_PURGED")))}});
      stack_variables(locals, params);
      (void)parser.next();
    }
    register_variables(registers);
    if (type_info) {
      type_info_signature(entry, at, *type_info);
    } else {
      // Path A: the return type, custom storage, the register parameters then the stack ones.
      if (return_type) ctx.apply("function_return", {{"entry", Value::text(at)}, {"type", Value::text(return_type->text)}});
      ctx.apply("function_flag", {{"entry", Value::text(at)}, {"flag", Value::text("custom")}, {"on", Value::boolean(true)}});
      Value::List all;
      for (auto* list : {&registers, &params}) {
        for (Variable& v : *list) all.push_back(Value::object(v.fields));
      }
      if (auto r = ctx.try_apply("function_update", {{"entry", Value::text(at)}, {"params", Value::list(std::move(all))}, {"mode", Value::text("custom")}, {"force", Value::boolean(true)}});
          !r) {
        const std::string desc = function_description(entry);
        const bool duplicate = r.error().message.find("Duplicate") != std::string::npos || r.error().message.find("conflicts with a symbol") != std::string::npos;
        ctx.log.append((duplicate ? "Could not set name of a parameter in function: " : "Bad parameter definition in function: ") + desc + ": " + r.error().message);
      }
    }
    // addLocalVars.
    for (Variable& v : locals) {
      const bool default_name = v.name.empty() || v.name == default_local_name(v.offset);
      v.fields.emplace_back("entry", Value::text(at));
      v.fields.emplace_back("source", Value::text(default_name ? "default" : "user"));
      if (auto r = ctx.try_apply("local_add", std::move(v.fields)); !r) {
        if (r.error().message.find("already exists") == std::string::npos && r.error().message.find("Duplicate") == std::string::npos) {
          throw error("ghidra.util.exception.InvalidInputException", r.error().message);
        }
        ctx.log.append("Could not add local variable to function " + function_description(entry) + ": " + v.name + ": " + r.error().message);
      }
    }
    entries.push_back(Value::object({{"address", Value::text(at)}}));
    (void)parser.end(fe);
  }

  /// tryToParseTypeInfoComment: whatever goes wrong, short of an apply that fails, is a parse.
  void type_info_signature(const XmlAddress& entry, const std::string& at, const std::string& text) {
    auto r = ctx.try_apply("function_prototype", {{"entry", Value::text(at)}, {"text", Value::text(text)}});
    const Value* outcome = r ? r->find("outcome") : nullptr;
    const std::string* what = outcome != nullptr ? outcome->as_text() : nullptr;
    if (what == nullptr || *what == "unparsed") {
      ctx.log.append("Unable to parse function definition: " + text);
    } else if (*what == "failed") {
      // funcDesc after the apply, so with any name it took.
      ctx.log.append("Failed to update function " + function_description(entry) + " with signature \"" + text + "\"");
    }
  }

  /// VariableUtilities.getDefaultLocalName for a stack offset, first use 0.
  [[nodiscard]] std::string default_local_name(std::int64_t offset) const {
    const bool res = ctx.language.compiler_spec().stack_grows_negative ? offset >= 0 : offset < 0;
    return std::string(res ? "local_res" : "local_") + hex(offset < 0 ? -offset : offset);
  }

  /// The function's name and entry, as the messages give them.
  [[nodiscard]] std::string function_description(const XmlAddress& entry) const {
    const auto symbol = ctx.sink.primary_symbol({entry.space->name, entry.offset});
    return (symbol ? symbol->name : std::string()) + "[" + entry.str() + "]";
  }
};

}  // namespace

void read_functions(Context& ctx) {
  PullParser& parser = *ctx.parser;
  Reader reader{ctx, !ctx.options.add_to || ctx.options.overwrite_symbols, {}};
  const Event& start = parser.start({"FUNCTIONS"});
  while (peek(parser).start) {
    const Event& fe = parser.start({"FUNCTION"});
    const std::string* entry_text = fe.attribute("ENTRY_POINT");
    if (entry_text == nullptr) throw error("java.lang.RuntimeException", "No entry point provided.");
    const auto entry = ctx.addresses.parse(entry_text);
    if (!entry) throw error("ghidra.program.model.address.AddressFormatException", "Incompatible Function Entry Point Address: " + *entry_text);
    try {
      reader.function(fe, *entry);
    } catch (const JavaError& ex) {
      (void)parser.discard_subtree(fe);
      ctx.log.append_exception(ex);
    }
  }
  (void)parser.end(start);
  if (reader.entries.empty()) return;
  ctx.apply("analysis_command", {{"command", Value::text("function_purge")}, {"entries", Value::list(reader.entries)}});
  ctx.apply("analysis_command", {{"command", Value::text("function_stack")}, {"entries", Value::list(std::move(reader.entries))}});
}

}  // namespace geryon::loaders::xml
