// DataTypesXmlMgr: DATATYPES' types. The first pass makes each structure, union and function
// definition empty (so what refers to it finds it) and fills in what it can; later passes fill in
// what referred to types made after it, until a pass gets no further; what's left is reported.

#include <algorithm>
#include <list>

#include "sections.hh"
#include "xml_types.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;
using Kind = TypeRef::Kind;

constexpr std::string_view kIllegalArgument = "java.lang.IllegalArgumentException";

/// XmlTreeNode: an element read whole, its children in document order, any of them removable.
struct Node {
  Event start, end;
  std::list<Node> children;

  [[nodiscard]] const Node* child(std::string_view tag) const {
    for (const Node& c : children) {
      if (c.start.name == tag) return &c;
    }
    return nullptr;
  }
  void set(const std::string& key, const std::string& value) {
    for (auto& [k, v] : start.attributes) {
      if (k == key) {
        v = value;
        return;
      }
    }
    start.attributes.emplace_back(key, value);
  }
};

Node read_node(PullParser& parser) {
  Node n;
  n.start = parser.start();
  while (true) {
    const Event* next = parser.peek();
    if (next == nullptr || !next->start) break;
    n.children.push_back(read_node(parser));
  }
  n.end = parser.end(n.start);
  return n;
}

/// A REGULAR_CMT child's text, or none.
std::optional<std::string> regular_comment(const Node& n) {
  const Node* c = n.child("REGULAR_CMT");
  if (c == nullptr) return std::nullopt;
  return c->end.text;
}

/// DataTypeImpl's checks of a new type's name.
void check_type_name(const std::string* name) {
  if (name == nullptr || name->empty()) throw JavaError(std::string(kIllegalArgument), "Name is null or empty!");
  const bool blank = std::ranges::all_of(*name, [](char c) { return static_cast<unsigned char>(c) <= 0x20; });
  const bool control = std::ranges::any_of(*name, [](char c) {
    const auto u = static_cast<unsigned char>(c);
    return u < 0x20 || u == 0x7f;
  });
  if (blank || control) throw JavaError(std::string(kIllegalArgument), "Invalid DataType name: " + *name);
}

std::string last_name(const std::string& path) { return path.substr(path.rfind('/') + 1); }

struct Manager {
  Context& ctx;

  JavaError op_error(const Error& e) { return JavaError(std::string(kIllegalArgument), e.message); }
  Value must(std::string op, Value::Object fields) {
    auto r = ctx.try_apply(std::move(op), std::move(fields));
    if (!r) throw op_error(r.error());
    return std::move(*r);
  }

  /// addDataType of a new empty composite or definition: the path it got (a .conflict where its
  /// name was another's), NAME rewritten to it.
  std::string place(Node& root, std::string_view kind, const std::string& category, const std::string& name, std::optional<std::string> description,
                    std::optional<int> length) {
    Value::Object fields{{"kind", Value::text(std::string(kind))}, {"path", Value::text(type_path(category, name))}};
    if (description) fields.emplace_back("description", Value::text(*description));
    if (length) fields.emplace_back("length", Value::integer(*length));
    const Value made = must("type_define", std::move(fields));
    const std::string path = made.as_text() != nullptr ? *made.as_text() : type_path(category, name);
    if (last_name(path) != name) root.set("NAME", last_name(path));
    return path;
  }

  /// A later pass's DTM.getDataType(path, name), as the kind it was made.
  std::string again(const std::string& category, const std::string* name, Kind kind, const char* java_class, const char* variable) {
    const auto there = name != nullptr ? ctx.sink.data_type(category, *name) : std::nullopt;
    if (!there) throw JavaError("java.lang.NullPointerException", std::string("Cannot invoke \"") + java_class + "\" because \"" + variable + "\" is null");
    if (there->kind != kind) throw JavaError("java.lang.ClassCastException", "class " + there->java_class + " cannot be cast to " + java_class);
    return there->path;
  }

  bool structure(Node& root, bool first) {
    const std::string* name = root.start.attribute("NAME");
    const std::string category = category_path(root.start.attribute("NAMESPACE"));
    const bool variable = root.start.has("VARIABLE_LENGTH") && parse_boolean(root.start.attribute("VARIABLE_LENGTH"));
    std::string path;
    if (first) {
      const int size = root.start.has("SIZE") ? parse_int(root.start.attribute("SIZE")) : 1;
      const std::optional<std::string> comment = regular_comment(root);
      check_type_name(name);
      if (size < 0) throw JavaError(std::string(kIllegalArgument), "Length can't be negative");
      path = place(root, "struct", category, *name, comment ? comment : std::optional<std::string>(""), size);
    } else {
      path = again(category, name, Kind::Structure, "ghidra.program.model.data.Structure", "struct");
    }
    bool all = true;
    for (auto it = root.children.begin(); it != root.children.end();) {
      if (it->start.name != "MEMBER") {
        ++it;
        continue;
      }
      const Event& e = it->start;
      const std::int32_t offset = parse_int(e.attribute("OFFSET"));
      std::optional<TypeRef> dt = find_data_type(ctx, e);
      if (!dt) {
        all = false;
        ++it;
        continue;
      }
      if (dt->terminated_string()) dt = builtin_ref(ctx, "string");
      if (dt->terminated_unicode()) dt = builtin_ref(ctx, "unicode");
      if (dt->length == 0) return false;
      const std::string* member_name = e.attribute("NAME");
      const std::optional<std::string> member_comment = regular_comment(*it);
      int size = dt->length;
      const int given = e.has("SIZE") ? parse_int(e.attribute("SIZE")) : -1;
      if (size <= 0) {
        size = given;
        if (size < 0) {
          ctx.log.append("No SIZE specified for member at offset " + std::to_string(offset) + " of structure " + last_name(path));
          size = 1;
        }
      }
      Value::Object fields{{"type", Value::text(path)}, {"member", Value::text(dt->text)}, {"length", Value::integer(size)}};
      if (member_name != nullptr) fields.emplace_back("name", Value::text(*member_name));
      if (member_comment) fields.emplace_back("comment", Value::text(*member_comment));
      int length = 1;
      if (variable) {
        const auto now = ctx.sink.data_type(category, last_name(path));
        if (now && !now->zero_length) length = now->length;
      }
      if (variable && offset >= length) {
        must("type_member_add", std::move(fields));
      } else {
        fields.emplace_back("offset", Value::integer(offset));
        must("type_member_replace", std::move(fields));
      }
      if (const Node* settings = it->child("DISPLAY_SETTINGS")) read_settings(settings->start);
      it = root.children.erase(it);
    }
    return all;
  }

  /// DisplaySettingsHandler.readSettings: each value read as Java reads it (a bad boolean
  /// throws). A component's own settings aren't stored yet.
  void read_settings(const Event& e) {
    if (e.has("ZERO_PAD")) (void)parse_boolean(e.attribute("ZERO_PAD"));
    if (e.has("SHOW_TERMINATOR")) (void)parse_boolean(e.attribute("SHOW_TERMINATOR"));
  }

  bool union_(Node& root, bool first) {
    const std::string* name = root.start.attribute("NAME");
    const std::string category = category_path(root.start.attribute("NAMESPACE"));
    std::string path;
    if (first) {
      const std::optional<std::string> comment = regular_comment(root);
      check_type_name(name);
      path = place(root, "union", category, *name, comment ? comment : std::optional<std::string>(""), std::nullopt);
    } else {
      path = again(category, name, Kind::Union, "ghidra.program.model.data.Union", "union");
    }
    bool all = true;
    for (auto it = root.children.begin(); it != root.children.end();) {
      if (it->start.name != "MEMBER") {
        ++it;
        continue;
      }
      const Event& e = it->start;
      const std::optional<TypeRef> dt = find_data_type(ctx, e);
      if (!dt) {
        all = false;
        ++it;
        continue;
      }
      const std::string* member_name = e.attribute("NAME");
      const std::optional<std::string> member_comment = regular_comment(*it);
      int size = dt->length;
      const int given = e.has("SIZE") ? parse_int(e.attribute("SIZE")) : -1;
      if (size <= 0) {
        size = given;
        if (size < 0) {
          ctx.log.append("No SIZE specified for member datatype " + dt->display_name + " of union " + last_name(path));
          size = 1;
        }
      } else if (given != -1 && given != size) {
        ctx.log.append("SIZE=" + *e.attribute("SIZE") + " specified for member datatype " + dt->display_name + " of union " + last_name(path) +
                       " does not agree with length of datatype (" + std::to_string(size) + ")");
      }
      Value::Object fields{{"type", Value::text(path)}, {"member", Value::text(dt->text)}, {"length", Value::integer(size)}};
      if (member_name != nullptr) fields.emplace_back("name", Value::text(*member_name));
      if (member_comment) fields.emplace_back("comment", Value::text(*member_comment));
      must("type_member_add", std::move(fields));
      it = root.children.erase(it);
    }
    return all;
  }

  bool function(Node& root, bool first) {
    bool all = true;
    const std::string* name = root.start.attribute("NAME");
    const std::string category = category_path(root.start.attribute("NAMESPACE"));
    std::string path;
    if (first) {
      check_type_name(name);
      path = place(root, "function", category, *name, std::nullopt, std::nullopt);
    } else {
      path = again(category, name, Kind::Function, "ghidra.program.model.data.FunctionDefinition", "funcDef");
    }
    for (auto it = root.children.begin(); it != root.children.end(); ++it) {
      if (it->start.name != "RETURN_TYPE") continue;
      if (const auto t = find_data_type(ctx, it->start)) {
        must("type_function_return", {{"type", Value::text(path)}, {"return", Value::text(t->text)}});
        root.children.erase(it);
      } else {
        all = false;
      }
      break;
    }
    for (auto it = root.children.begin(); it != root.children.end();) {
      if (it->start.name != "PARAMETER") {
        ++it;
        continue;
      }
      const std::optional<std::string> comment = regular_comment(*it);
      const std::optional<TypeRef> t = find_data_type(ctx, it->start);
      if (!t) {
        all = false;
        ++it;
        continue;
      }
      const std::int32_t ordinal = parse_int(it->start.attribute("ORDINAL"));
      const std::string* param_name = it->start.attribute("NAME");
      if (t->length == 0) return false;
      if (t->length < 0 && it->start.has("SIZE")) (void)parse_int(it->start.attribute("SIZE"));
      if (t->length <= 0) throw JavaError(std::string(kIllegalArgument), "Fixed length data type expected");
      Value::Object fields{{"type", Value::text(path)}, {"ordinal", Value::integer(ordinal)}, {"member", Value::text(t->text)}};
      if (param_name != nullptr) fields.emplace_back("name", Value::text(*param_name));
      if (comment) fields.emplace_back("comment", Value::text(*comment));
      must("type_function_argument", std::move(fields));
      it = root.children.erase(it);
    }
    return all;
  }

  bool enumeration(Node& root) {
    const std::string* name = root.start.attribute("NAME");
    const std::optional<std::string> description = regular_comment(root);
    const std::string category = category_path(root.start.attribute("NAMESPACE"));
    // parseInt(SIZE, 4): within an int.
    int size = 4;
    if (const std::string* s = root.start.attribute("SIZE")) {
      const std::int64_t v = parse_long(s);
      if (v < INT32_MIN || v > INT32_MAX) {
        throw JavaError("java.lang.NumberFormatException", "Integer value " + std::to_string(v) + " out of range: [-2147483648..2147483647]");
      }
      size = static_cast<int>(v);
    }
    check_type_name(name);
    if (size < 1 || size > 8) throw JavaError(std::string(kIllegalArgument), "unsupported enum length: " + std::to_string(size));
    Value::List values;
    for (const Node& c : root.children) {
      if (c.start.name != "ENUM_ENTRY") continue;
      const std::string* entry = c.start.attribute("NAME");
      const std::int64_t value = parse_long(c.start.attribute("VALUE"));
      const std::string* comment = c.start.attribute("COMMENT");
      Value::Object v{{"name", Value::text(entry != nullptr ? *entry : "")}, {"value", Value::integer(value)}};
      if (comment != nullptr) v.emplace_back("comment", Value::text(*comment));
      values.push_back(Value::object(std::move(v)));
    }
    must("type_define", {{"kind", Value::text("enum")},
                         {"path", Value::text(type_path(category, *name))},
                         {"length", Value::integer(size)},
                         {"description", Value::text(description.value_or(""))},
                         {"values", Value::list(std::move(values))}});
    return true;
  }

  bool typedef_(Node& root) {
    const std::string* name = root.start.attribute("NAME");
    const std::string category = category_path(root.start.attribute("NAMESPACE"));
    const std::optional<TypeRef> dt = find_data_type(ctx, root.start);
    if (!dt) return false;
    const int given = root.start.has("SIZE") ? parse_int(root.start.attribute("SIZE")) : -1;
    if (given != -1 && given != dt->length) {
      ctx.log.append("SIZE=" + *root.start.attribute("SIZE") + " specified on type-def " + (name != nullptr ? *name : "null") +
                     " does not agree with length of datatype " + dt->display_name + " (" + std::to_string(dt->length) + ")");
    }
    check_type_name(name);
    if (dt->dynamic) throw JavaError(std::string(kIllegalArgument), "TypeDef data type may not be a Dynamic data type: " + dt->name);
    if (dt->factory) throw JavaError(std::string(kIllegalArgument), "TypeDef data type may not be a Factory data type: " + dt->name);
    must("type_define", {{"kind", Value::text("typedef")}, {"path", Value::text(type_path(category, *name))}, {"type", Value::text(dt->text)}});
    return true;
  }

  /// process: whether the node is done with (what went wrong logged makes it so).
  bool process(Node& root, bool first) {
    const std::string& name = root.start.name;
    try {
      if (name == "STRUCTURE") return structure(root, first);
      if (name == "UNION") return union_(root, first);
      if (name == "FUNCTION_DEF") return function(root, first);
      if (name == "ENUM") return enumeration(root);
      if (name == "TYPE_DEF") return typedef_(root);
      ctx.log.append("Unrecognized datatype tag: " + name);
    } catch (const JavaError& e) {
      ctx.log.append_exception(e);
    }
    return true;
  }

  /// logError: the node, then every child left in it, each by its own start line.
  void report(const Node& n, const std::string& parent) {
    const std::string* dt = n.start.attribute("DATATYPE");
    if (dt == nullptr) dt = n.start.attribute("DATATYPE_NAME");
    ctx.log.log().append("Line #" + std::to_string(n.start.line) + " - Couldn't create DataType: " + (dt != nullptr ? *dt : "null") + " in " + parent);
    for (const Node& c : n.children) report(c, parent);
  }
};

}  // namespace

void read_data_types(Context& ctx) {
  PullParser& parser = *ctx.parser;
  Manager m{ctx};
  (void)parser.next();
  std::list<Node> todo;
  while (true) {
    const Event* e = parser.peek();
    if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.isEnd()\" because \"element\" is null");
    if (!e->start && e->name == "DATATYPES") {
      (void)parser.next();
      break;
    }
    Node root = read_node(parser);
    if (!m.process(root, true)) todo.push_back(std::move(root));
  }
  for (bool progressed = true; progressed;) {
    progressed = false;
    for (auto it = todo.begin(); it != todo.end();) {
      if (m.process(*it, false)) {
        it = todo.erase(it);
        progressed = true;
      } else {
        ++it;
      }
    }
  }
  for (const Node& n : todo) {
    const std::string* name = n.start.attribute("NAME");
    m.report(n, n.start.name + ": " + (name != nullptr ? *name : ""));
  }
}

}  // namespace geryon::loaders::xml
