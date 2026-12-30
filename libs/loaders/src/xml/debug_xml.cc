// DecompileDebugXmlLoader: what Debug Function Decompilation writes (<xml_savefile>), loaded
// back as a program: its byte chunks, data types, namespaces, functions with their variables,
// labels and typed symbols, comments, string bytes and register values. Ghidra's own loader
// stops at the first <equatesymbol> (most dumps hold one) and at a symbol kind it doesn't read;
// Geryon logs those and goes on.

#include <algorithm>
#include <cctype>
#include <cstring>

#include "../items.hh"
#include "../registry.hh"
#include "program_xml.hh"
#include "xml_address.hh"
#include "xml_document.hh"

namespace geryon::loaders {

namespace {

using changeset::Value;
using xml::Event;
using xml::JavaError;
using xml::PullParser;

constexpr std::string_view kName = "Decompiler Debug XML";
constexpr std::string_view kXmlException = "ghidra.xml.XmlException";

/// The root element's name, past an XML declaration, comments, processing instructions and a
/// DOCTYPE: so other files' imports don't pay for parsing them as this.
std::string root_element(std::span<const std::byte> bytes) {
  const std::string_view text(reinterpret_cast<const char*>(bytes.data()), std::min<std::size_t>(bytes.size(), 64 * 1024));
  std::size_t i = text.starts_with("\xEF\xBB\xBF") ? 3 : 0;
  while (i < text.size()) {
    while (i < text.size() && std::isspace(static_cast<unsigned char>(text[i]))) ++i;
    if (i >= text.size() || text[i] != '<') return {};
    if (text.compare(i, 4, "<!--") == 0) {
      const std::size_t end = text.find("-->", i + 4);
      if (end == std::string_view::npos) return {};
      i = end + 3;
    } else if (text.compare(i, 2, "<?") == 0 || text.compare(i, 2, "<!") == 0) {
      const std::size_t end = text.find('>', i);
      if (end == std::string_view::npos) return {};
      i = end + 1;
    } else {
      std::size_t j = i + 1;
      while (j < text.size() && !std::isspace(static_cast<unsigned char>(text[j])) && text[j] != '>' && text[j] != '/') ++j;
      return std::string(text.substr(i + 1, j - i - 1));
    }
  }
  return {};
}

/// DecompileDebugProgramInfo: the image base's text, the compiler spec and the language.
struct ProgramInfo {
  std::optional<std::string> offset;
  std::string compiler, language;
};

/// getProgramInfo: the first <binaryimage>'s arch and the first <bytechunk>'s offset. Anything
/// thrown on the way (the file isn't XML, no arch, no ':' in it) is none.
std::optional<ProgramInfo> program_info(std::shared_ptr<const xml::Document> doc) {
  try {
    PullParser parser(std::move(doc));
    const std::string* arch = nullptr;
    std::string empty;
    std::optional<std::string> offset = std::string();
    arch = &empty;
    while (parser.has_next()) {
      const Event* e = parser.next();
      if (e == nullptr) break;
      if (e->start && e->name == "binaryimage") {
        arch = e->attribute("arch");
      } else if (e->start && e->name == "bytechunk") {
        const std::string* o = e->attribute("offset");
        offset = o != nullptr ? std::optional<std::string>(*o) : std::nullopt;
        break;
      }
    }
    if (arch == nullptr) return std::nullopt;  // the NullPointerException
    const std::size_t colon = arch->rfind(':');
    if (colon == std::string::npos) return std::nullopt;  // StringIndexOutOfBoundsException
    return ProgramInfo{offset, arch->substr(colon + 1), arch->substr(0, colon)};
  } catch (const JavaError&) {
    return std::nullopt;
  }
}

/// SpecXmlUtils.decodeLong: hex after "0x", else decimal; Java's NumberFormatException otherwise.
std::int64_t decode_long(const std::string* text) {
  if (text == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.startsWith(String)\" because \"s\" is null");
  std::string s = *text;
  int base = 10;
  bool negative = false;
  std::size_t i = 0;
  if (!s.empty() && s[0] == '-') {
    negative = true;
    i = 1;
  }
  if (s.compare(i, 2, "0x") == 0 || s.compare(i, 2, "0X") == 0) {
    base = 16;
    i += 2;
  }
  if (i >= s.size()) throw JavaError("java.lang.NumberFormatException", "For input string: \"" + s + "\"");
  std::uint64_t v = 0;
  for (; i < s.size(); ++i) {
    const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
    int d = -1;
    if (c >= '0' && c <= '9') d = c - '0';
    if (base == 16 && c >= 'a' && c <= 'f') d = c - 'a' + 10;
    if (d < 0) throw JavaError("java.lang.NumberFormatException", "For input string: \"" + s + "\"");
    v = v * static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(d);
  }
  return negative ? -static_cast<std::int64_t>(v) : static_cast<std::int64_t>(v);
}

/// HexFormat.parseHex: an even number of hex digits.
std::optional<std::vector<std::byte>> parse_hex(const std::string& text) {
  if (text.size() % 2 != 0) return std::nullopt;
  std::vector<std::byte> out;
  out.reserve(text.size() / 2);
  for (std::size_t i = 0; i < text.size(); i += 2) {
    unsigned v = 0;
    for (int k = 0; k < 2; ++k) {
      const char c = static_cast<char>(std::tolower(static_cast<unsigned char>(text[i + static_cast<std::size_t>(k)])));
      if (c >= '0' && c <= '9') v = v * 16 + static_cast<unsigned>(c - '0');
      else if (c >= 'a' && c <= 'f') v = v * 16 + static_cast<unsigned>(c - 'a' + 10);
      else return std::nullopt;
    }
    out.push_back(static_cast<std::byte>(v));
  }
  return out;
}

std::string trim(std::string s) {
  std::size_t a = 0, b = s.size();
  while (a < b && static_cast<unsigned char>(s[a]) <= ' ') ++a;
  while (b > a && static_cast<unsigned char>(s[b - 1]) <= ' ') --b;
  return s.substr(a, b - a);
}

std::string without(std::string s, char c) {
  std::erase(s, c);
  return s;
}

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// A type the import has resolved: its path for items, and what Java asks of it.
struct Type {
  std::string path;  ///< "void" for a VoidDataType that isn't resolved
  std::string name;
  std::string display_name;
  int length = 0;
};

/// DataTypeKey: a name and an id, ordered by the name then (int) of the ids' difference.
struct Key {
  std::string name;
  std::int64_t value = 0;
  [[nodiscard]] bool same(const Key& o) const { return name == o.name && static_cast<std::int32_t>(value - o.value) == 0; }
};

/// What a load reads: the parser, the log, the program, and the maps the managers keep.
class Reader {
 public:
  Reader(PullParser& parser, xml::XmlLog& log, ProgramSink& sink, const Language& language, const compat::Profile& profile, std::string program_name)
      : parser_(parser), log_(log), sink_(sink), language_(language), profile_(profile), program_name_(std::move(program_name)),
        addresses_(language.addresses()) {
    scopes_[0] = 0;  // the global namespace
  }

  /// DecompileDebugFormatManager.read: every section in document order. Its log ends with
  /// "Finished import" whatever happens; what Java throws on is thrown on.
  void read() {
    log_.set_parser(&parser_);
    log_.append("Beginning Load");
    try {
      const Event saved = parser_.start({"xml_savefile"});
      std::optional<Event> save_state;
      while (const Event* next = parser_.peek()) {
        if (!next->start) break;
        const std::string name = next->name;
        if (name == "binaryimage") {
          const Event e = parser_.start({"binaryimage"});
          binary_image();
          parser_.end(e);
        } else if (name == "coretypes" || name == "typegrp") {
          const Event e = parser_.start({name});
          while (const Event* t = parser_.peek()) {
            if (!t->start) break;
            (void)type_tag();
          }
          parser_.end(e);
        } else if (name == "save_state") {
          save_state = parser_.start({"save_state"});  // wraps the rest, ended after them
        } else if (name == "db") {
          const Event e = parser_.start({"db"});
          db();
          parser_.end(e);
        } else if (name == "commentdb") {
          const Event e = parser_.start({"commentdb"});
          while (const Event* c = parser_.peek()) {
            if (!(c->start && c->name == "comment")) break;
            comment();
          }
          parser_.end(e);
        } else if (name == "stringmanage") {
          const Event e = parser_.start({"stringmanage"});
          while (const Event* s = parser_.peek()) {
            if (!(s->start && s->name == "string")) break;
            string_bytes();
          }
          parser_.end(e);
        } else if (name == "context_points") {
          const Event e = parser_.start({"context_points"});
          context_points();
          parser_.end(e);
        } else {
          unsupported(name);
          parser_.discard_subtree(name);
        }
      }
      if (!save_state) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
      parser_.end(*save_state);
      parser_.end(saved);
    } catch (...) {
      log_.append("Finished import");
      throw;
    }
    log_.append("Finished import");
  }

  /// A decompiler data test (Ghidra offers these and then fails): its image's byte chunks as
  /// above, each <symbol> a label, and what its script runs and its string matches expect in the
  /// log, for whoever reproduces it.
  void read_test() {
    log_.set_parser(&parser_);
    log_.append("Beginning Load");
    const Event root = parser_.start({"decompilertest"});
    while (const Event* next = parser_.peek()) {
      if (!next->start) break;
      const std::string name = next->name;
      if (name == "binaryimage") {
        const Event e = parser_.start({"binaryimage"});
        while (const Event* inner = parser_.peek()) {
          if (!inner->start) break;
          if (inner->name == "bytechunk") {
            byte_chunk(true);
          } else if (inner->name == "symbol") {
            const Event sym = parser_.start({"symbol"});
            const Located at = restore(sym);
            const std::string* label = sym.attribute("name");
            if (label != nullptr) {
              if (auto r = try_apply("create_label", {{"address", Value::text(item(at.at))}, {"name", Value::text(*label)}, {"source", Value::text("imported")}}); !r) {
                log_.append("Could not label " + *label + ": " + r.error().message);
              }
            }
            parser_.discard_subtree(sym);
          } else {
            discard_unsupported();
          }
        }
        parser_.end(e);
      } else if (name == "script") {
        const Event e = parser_.start({"script"});
        while (const Event* com = parser_.peek()) {
          if (!(com->start && com->name == "com")) break;
          parser_.start({"com"});
          log_.append("Script: " + trim(parser_.end().text));
        }
        parser_.end(e);
      } else if (name == "stringmatch") {
        const Event e = parser_.start({"stringmatch"});
        const std::string* label = e.attribute("name");
        const std::string* min = e.attribute("min");
        const std::string* max = e.attribute("max");
        const Event end = parser_.end(e);
        log_.append("Expected " + (label != nullptr ? *label : std::string()) + " (" + (min != nullptr ? *min : std::string("?")) + " to " +
                    (max != nullptr ? *max : std::string("?")) + " times): " + trim(end.text));
      } else {
        unsupported(name);
        parser_.discard_subtree(name);
      }
    }
    parser_.end(root);
    log_.append("Finished import");
  }

 private:
  // --- what goes wrong -------------------------------------------------------------------------

  /// "Level N tag not currently supported: name", at the next event's line.
  void unsupported(const std::string& name) {
    log_.append("Level " + std::to_string(parser_.current_level()) + " tag not currently supported: " + name);
  }
  void discard_unsupported() {
    const Event* next = parser_.peek();
    unsupported(next != nullptr ? next->name : std::string());
    parser_.discard_subtree();
  }
  /// What an item that failed throws in Java, for appendException.
  static JavaError failure(std::string_view type, const Error& e) { return JavaError(std::string(type), e.message); }

  Result<Value> try_apply(std::string op, Value::Object fields) { return sink_.apply(detail::item(std::move(op), std::move(fields))); }

  // --- addresses -------------------------------------------------------------------------------

  /// AddressXML.restoreXml(el, cspec).getFirstAddress: a <register name=>, else space and offset.
  struct Located {
    xml::XmlAddress at;
    std::int64_t offset = 0;
    int size = 0;
    const program::Register* reg = nullptr;
  };
  Located restore(const Event& e) {
    Located l;
    if (e.name == "register") {
      const std::string* name = e.attribute("name");
      if (name == nullptr) throw JavaError("ghidra.util.xml.XmlParseException", "Missing pentry register name");
      l.reg = language_.registers().find(*name);
      if (l.reg == nullptr) throw JavaError("ghidra.util.xml.XmlParseException", "Unknown pentry register: " + *name);
      l.at = xml::XmlAddress{l.reg->space, l.reg->offset, std::nullopt};
      l.offset = static_cast<std::int64_t>(l.reg->offset);
      l.size = l.reg->min_bytes();
      return l;
    }
    const std::string* space_name = e.attribute("space");
    const program::AddressSpace* space = space_name != nullptr ? space_named(*space_name) : nullptr;
    if (space == nullptr) throw JavaError("ghidra.util.xml.XmlParseException", "Unknown address space: " + (space_name != nullptr ? *space_name : "null"));
    l.offset = decode_long(e.attribute("offset"));
    if (const std::string* size = e.attribute("size")) l.size = static_cast<int>(decode_long(size));
    l.at = xml::XmlAddress{space, space->normal_offset(static_cast<std::uint64_t>(l.offset)), std::nullopt};
    return l;
  }
  /// CompilerSpec.getAddressSpace: the language's spaces, the stack included.
  [[nodiscard]] const program::AddressSpace* space_named(const std::string& name) const {
    for (const auto& s : language_.addresses().spaces()) {
      if (s->name == name) return s.get();
    }
    return nullptr;
  }
  [[nodiscard]] static std::string item(const xml::XmlAddress& a) { return a.space->name + ":" + hex(a.offset); }
  /// Memory.contains(start, end): every byte in a block, the blocks one after another.
  [[nodiscard]] bool in_memory(const xml::XmlAddress& first, std::uint64_t length) const {
    const std::vector<BlockInfo> blocks = sink_.blocks();
    std::uint64_t at = first.offset;
    const std::uint64_t last = first.offset + length - 1;
    while (true) {
      const auto b = std::ranges::find_if(blocks, [&](const BlockInfo& x) { return x.contains({first.space->name, at}); });
      if (b == blocks.end()) return false;
      const std::uint64_t end = b->start.offset + b->length - 1;
      if (end >= last) return true;
      at = end + 1;
    }
  }

  // --- <binaryimage> ---------------------------------------------------------------------------

  void binary_image() {
    while (const Event* next = parser_.peek()) {
      if (!next->start) break;
      if (next->name != "bytechunk") {
        discard_unsupported();
        continue;
      }
      // DecompileDebugByteManager.parse: the chunks one after another.
      while (const Event* chunk = parser_.peek()) {
        if (chunk->name != "bytechunk") break;
        byte_chunk();
      }
    }
  }

  /// A <bytechunk>: in a dump, its text trimmed and without its line breaks, as Java reads it
  /// (an indented line is Java's IllegalArgumentException); in a data test, every space gone.
  void byte_chunk(bool lenient = false) {
    const Event start = parser_.start({"bytechunk"});
    const std::string* offset = start.attribute("offset");
    const auto address = offset != nullptr ? addresses_.get(*offset) : std::nullopt;
    const Event end = parser_.end(start);
    std::string text = without(trim(end.text), '\n');
    if (lenient) std::erase_if(text, [](char c) { return std::isspace(static_cast<unsigned char>(c)) != 0; });
    const auto bytes = parse_hex(text);
    if (!bytes) throw JavaError("java.lang.IllegalArgumentException", "Invalid hexadecimal string");
    if (!address) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.address.Address.getAddressSpace()\" because \"start\" is null");
    // generateMemoryChunk: a zero-filled block named after the program, then the bytes.
    const std::string attachment = "chunk" + std::to_string(chunks_++);
    const auto& kept = held_.emplace_back(std::make_shared<std::vector<std::byte>>(*bytes));
    sink_.attach(attachment, Attachment{kept, std::span<const std::byte>(*kept)});
    auto made = try_apply("block_from_runs", {{"name", Value::text(program_name_)},
                                              {"address", Value::text(item(*address))},
                                              {"length", Value::integer(static_cast<std::int64_t>(bytes->size()))},
                                              {"fill", Value::integer(0)},
                                              {"runs", Value::list({Value::object({{"offset", Value::integer(0)},
                                                                                   {"attachment", Value::text(attachment)},
                                                                                   {"from", Value::integer(0)},
                                                                                   {"length", Value::integer(static_cast<std::int64_t>(bytes->size()))}})})}});
    if (!made) {
      log_.append_exception(failure(bytes->empty() ? "java.lang.IllegalArgumentException" : "ghidra.program.model.mem.MemoryConflictException", made.error()));
      log_.append("Error attempting to load memory chunk");
    }
  }

  // --- data types (DecompileDebugDataTypeManager) ------------------------------------------------

  [[nodiscard]] std::optional<Type> mapped(const Key& key) const {
    for (const auto& [k, t] : types_) {
      if (k.same(key)) return t;
    }
    return std::nullopt;
  }
  void map(const Key& key, const Type& t) {
    for (auto& [k, v] : types_) {
      if (k.same(key)) {
        v = t;
        return;
      }
    }
    types_.emplace_back(key, t);
  }
  static Key key_of(const Event& e) {
    const std::string* name = e.attribute("name");
    const std::string* id = e.attribute("id");
    if (name == nullptr || id == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.startsWith(String)\" because \"id\" is null");
    return Key{*name, decode_long(id)};
  }
  /// What the program says of a type it resolved.
  Type described(const std::string& path) {
    Type t;
    t.path = path;
    const std::size_t slash = path.rfind('/');
    const std::string category = slash == std::string::npos || slash == 0 ? "/" : path.substr(0, slash);
    const std::string name = slash == std::string::npos ? path : path.substr(slash + 1);
    if (const auto info = sink_.data_type(category, name)) {
      t.name = info->name;
      t.display_name = info->display_name;
      t.length = info->program_length != 0 ? info->program_length : info->length;
    } else {
      t.name = name;
      t.display_name = name;
    }
    return t;
  }
  /// resolveAndMapDataType: resolved with RENAME_AND_ADD, and kept under the key.
  Type resolved(const Key& key, Result<Value> made) {
    if (!made || made->as_text() == nullptr) throw JavaError("java.lang.IllegalArgumentException", made ? "no path" : made.error().message);
    Type t = described(*made->as_text());
    map(key, t);
    return t;
  }
  Type define(const Key& key, Value::Object fields) { return resolved(key, try_apply("type_define", std::move(fields))); }

  /// parseDataTypeTag.
  std::optional<Type> type_tag() {
    const Event* next = parser_.peek();
    if (next == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because the return value of \"ghidra.xml.XmlPullParser.peek()\" is null");
    const std::string name = next->name;
    if (name == "type") return type();
    if (name == "typeref") {
      const Event e = parser_.start({"typeref"});
      const auto t = mapped(key_of(e));
      if (!t) log_.append("Data Type referenced without first being created.");
      parser_.end(e);
      return t;
    }
    if (name == "def") return def();
    if (name == "void") {
      const Event e = parser_.start({"void"});
      parser_.end(e);
      return Type{"void", "void", "void", 0};
    }
    unsupported(name);
    parser_.discard_subtree();
    return std::nullopt;
  }

  std::optional<Type> type() {
    const std::string* metatype = parser_.peek()->attribute("metatype");
    if (metatype == nullptr) return base_type();
    if (*metatype == "ptr") return pointer(false);
    if (*metatype == "ptrrel") return pointer(true);
    if (*metatype == "array") return array();
    if (*metatype == "struct") return structure();
    if (*metatype == "union") return union_type();
    if (*metatype == "enum_int" || *metatype == "enum_uint") return enumeration();
    return base_type();
  }

  /// A type that must be there: Java dereferences a null one.
  static const Type& need(const std::optional<Type>& t) {
    if (!t) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.data.DataType.getLength()\" because \"fieldDT\" is null");
    return *t;
  }

  std::optional<Type> def() {
    const Event e = parser_.start({"def"});
    const Key key = key_of(e);
    // Java returns a typedef it has without reading the rest of the element.
    if (auto t = mapped(key)) return t;
    const Type base = need(type_tag());
    const Type t = define(key, {{"kind", Value::text("typedef")}, {"path", Value::text("/" + key.name + "/" + key.name)}, {"type", Value::text(base.path)}});
    parser_.end(e);
    return t;
  }

  std::optional<Type> enumeration() {
    const Event e = parser_.start({"type"});
    const Key key = key_of(e);
    const int length = static_cast<int>(decode_long(e.attribute("size")));
    Type t;
    if (auto have = mapped(key)) {
      t = *have;
    } else {
      t = define(key, {{"kind", Value::text("enum")}, {"path", Value::text("/" + key.name + "/" + key.name)}, {"length", Value::integer(length)}});
    }
    while (const Event* v = parser_.peek()) {
      if (v->name != "val") break;
      const Event ve = parser_.start({"val"});
      const std::string* name = ve.attribute("name");
      if (auto r = try_apply("type_enum_add", {{"type", Value::text(t.path)},
                                               {"name", Value::text(name != nullptr ? *name : std::string())},
                                               {"value", Value::integer(static_cast<std::int32_t>(decode_long(ve.attribute("value"))))}});
          !r) {
        throw JavaError("java.lang.IllegalArgumentException", r.error().message);
      }
      parser_.end(ve);
    }
    parser_.end(e);
    return t;
  }

  std::optional<Type> union_type() {
    const Event e = parser_.start({"type"});
    const Key key = key_of(e);
    const int size = static_cast<int>(decode_long(e.attribute("size")));
    Type t;
    if (auto have = mapped(key)) {
      t = *have;
    } else {
      t = define(key, {{"kind", Value::text("union")}, {"path", Value::text("/" + key.name + "/" + key.name)}, {"members", Value::list({})}});
    }
    if (e.has("incomplete") || size == 0) {
      parser_.end(e);
      return t;
    }
    while (const Event* f = parser_.peek()) {
      if (f->name.find("field") == std::string::npos) break;
      if (f->name == "field") {
        const Event fe = parser_.start({"field"});
        const Type member = need(type_tag());
        // Union.add(fieldDT, length, key.name(), ""): each member named after the union.
        if (auto r = try_apply("type_member_add", {{"type", Value::text(t.path)},
                                                   {"member", Value::text(member.path)},
                                                   {"length", Value::integer(member.length)},
                                                   {"name", Value::text(key.name)},
                                                   {"comment", Value::text("")}});
            !r) {
          throw JavaError("java.lang.IllegalArgumentException", r.error().message);
        }
        parser_.end(fe);
      } else if (f->name == "bitfield") {
        const Event be = parser_.start({"bitfield"});
        const int bits = static_cast<int>(decode_long(be.attribute("size")));
        const std::string* name = be.attribute("name");
        const Type base = need(type_tag());
        if (auto r = try_apply("type_bitfield_insert", {{"type", Value::text(t.path)},
                                                        {"base", Value::text(base.path)},
                                                        {"bits", Value::integer(bits)},
                                                        {"name", Value::text(name != nullptr ? *name : std::string())}});
            !r) {
          log_.append_exception(failure("ghidra.program.model.data.InvalidDataTypeException", r.error()));
        }
        parser_.end(be);
      } else {
        break;  // a name with "field" in it that's neither: Java loops on it for ever
      }
    }
    parser_.end(e);
    return t;
  }

  std::optional<Type> array() {
    const Event e = parser_.start({"type"});
    const int count = static_cast<int>(decode_long(e.attribute("arraysize")));
    const Type base = need(type_tag());
    const Key key{base.name + "array", id_value()};
    auto made = try_apply("type_resolve", {{"type", Value::text(base.path + "[" + std::to_string(count) + "]")}});
    const Type t = resolved(key, std::move(made));
    parser_.end(e);
    return t;
  }

  std::optional<Type> pointer(bool relative) {
    const Event e = parser_.start({"type"});
    const int size = static_cast<int>(decode_long(e.attribute("size")));
    std::int64_t offset = 0;
    if (relative) offset = decode_long(e.attribute("off"));
    const Type base = need(type_tag());
    const Key key{base.name + (relative ? "relptr" : "ptr"), id_value()};
    Type t;
    if (relative) {
      // PointerTypedef(base's name, base, size, dtm, offset): an offset pointer typedef.
      t = define(key, {{"kind", Value::text("typedef")},
                       {"path", Value::text("/" + base.name)},
                       {"type", Value::text(base.path + " *" + std::to_string(size * 8))},
                       {"pointer_type", Value::integer(1)},
                       {"component_offset", Value::integer(offset)}});
    } else {
      t = resolved(key, try_apply("type_resolve", {{"type", Value::text(base.path + " *" + std::to_string(size * 8))}}));
    }
    parser_.end(e);
    return t;
  }

  /// idHolder's value: the last base type's id (Java's NullPointerException before any).
  [[nodiscard]] std::int64_t id_value() const {
    if (!id_holder_) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.startsWith(String)\" because \"id\" is null");
    return *id_holder_;
  }

  std::optional<Type> structure() {
    const Event e = parser_.start({"type"});
    const Key key = key_of(e);
    const int size = static_cast<int>(decode_long(e.attribute("size")));
    Type t;
    if (auto have = mapped(key)) {
      t = *have;
    } else {
      // StructureDataType(name, size): in the root, its bytes undefined.
      t = define(key, {{"kind", Value::text("struct")}, {"path", Value::text("/" + key.name)}, {"length", Value::integer(size)}, {"members", Value::list({})}});
    }
    if (e.has("incomplete") || size == 0) {
      parser_.end(e);
      return t;
    }
    while (const Event* f = parser_.peek()) {
      if (f->name.find("field") == std::string::npos) break;
      if (f->name == "field") {
        const Event fe = parser_.start({"field"});
        const int offset = static_cast<int>(decode_long(fe.attribute("offset")));
        const std::string* name = fe.attribute("name");
        const Type member = need(type_tag());
        if (auto r = try_apply("type_member_replace", {{"type", Value::text(t.path)},
                                                       {"offset", Value::integer(offset)},
                                                       {"member", Value::text(member.path)},
                                                       {"length", Value::integer(member.length)},
                                                       {"name", Value::text(name != nullptr ? *name : std::string())},
                                                       {"comment", Value::text("")}});
            !r) {
          throw JavaError("java.lang.IllegalArgumentException", r.error().message);
        }
        parser_.end(fe);
      } else if (f->name == "bitfield") {
        const Event be = parser_.start({"bitfield"});
        const int bits = static_cast<int>(decode_long(be.attribute("size")));
        const std::string* name = be.attribute("name");
        const int byte_offset = static_cast<int>(decode_long(be.attribute("offset")));
        const int bit_offset = static_cast<int>(decode_long(be.attribute("first")));
        const int byte_width = (bit_offset + bits + 7) / 8;
        const Type base = need(type_tag());
        if (auto r = try_apply("type_bitfield_insert", {{"type", Value::text(t.path)},
                                                        {"base", Value::text(base.path)},
                                                        {"bits", Value::integer(bits)},
                                                        {"offset", Value::integer(byte_offset)},
                                                        {"byte_width", Value::integer(byte_width)},
                                                        {"bit_offset", Value::integer(bit_offset)},
                                                        {"name", Value::text(name != nullptr ? *name : std::string())}});
            !r) {
          log_.append_exception(failure("ghidra.program.model.data.InvalidDataTypeException", r.error()));
        }
        parser_.end(be);
      } else {
        break;
      }
    }
    parser_.end(e);
    return t;
  }

  /// retreiveBaseType: the type the map has, else the built-in of the name lower-cased.
  std::optional<Type> base_type() {
    const Event e = parser_.start({"type"});
    const Key key = key_of(e);
    id_holder_ = key.value;
    std::optional<Type> t = mapped(key);
    if (!t) {
      std::string lower = key.name;
      std::ranges::transform(lower, lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      const bool builtin = std::ranges::any_of(profile_.builtins, [&](const compat::BuiltinType& b) { return b.name == lower && b.category == "/"; });
      if (lower == "undefined") {
        // DataType.DEFAULT, which resolves to itself.
        t = Type{"undefined", "undefined", "undefined", 1};
        map(key, *t);
      } else if (builtin) {
        t = resolved(key, try_apply("type_resolve", {{"type", Value::text(lower)}}));
      } else {
        log_.append("Type tag " + key.name + " didn't resolve");
      }
    }
    parser_.end(e);
    return t;
  }

  // --- <db> ------------------------------------------------------------------------------------

  void db() {
    while (const Event* next = parser_.peek()) {
      if (!next->start) break;
      if (next->name != "scope") {
        discard_unsupported();
        continue;
      }
      const Event scope = parser_.start({"scope"});
      const std::int64_t id = decode_long(scope.attribute("id"));
      const std::string* name = scope.attribute("name");
      std::int64_t parent_id = 0;
      if (const Event* p = parser_.peek(); p != nullptr && p->name == "parent") {
        const Event pe = parser_.start({"parent"});
        parent_id = decode_long(pe.attribute("id"));
        parser_.end(pe);
      }
      std::optional<std::int64_t> ns;
      if (auto it = scopes_.find(id); it != scopes_.end()) {
        ns = it->second;
      } else {
        const auto parent = scopes_.find(parent_id);
        Value::Object fields{{"name", Value::text(name != nullptr ? *name : std::string())}, {"source", Value::text("imported")}};
        if (parent != scopes_.end()) fields.emplace_back("parent_id", Value::integer(parent->second));
        auto made = try_apply("create_namespace", std::move(fields));
        if (made && made->as_int()) {
          ns = *made->as_int();
          scopes_[id] = *ns;
        } else {
          log_.append_exception(JavaError(made ? "ghidra.util.exception.InvalidInputException" : namespace_failure(made.error().message),
                                          made ? std::string() : made.error().message));
        }
      }
      scope_subtree(ns);
      parser_.end(scope);
    }
  }

  static std::string namespace_failure(const std::string& message) {
    return message.find("already exists") != std::string::npos ? "ghidra.util.exception.DuplicateNameException" : "ghidra.util.exception.InvalidInputException";
  }

  void scope_subtree(std::optional<std::int64_t> ns) {
    std::optional<Event> symbols;
    while (const Event* next = parser_.peek()) {
      if (!next->start) break;
      const std::string name = next->name;
      if (name == "symbollist") {
        symbols = parser_.start({"symbollist"});
      } else if (name == "mapsym") {
        const Event mapsym = parser_.start({"mapsym"});
        const Event* kind = parser_.peek();
        const std::string what = kind != nullptr ? kind->name : std::string();
        if (what == "function") {
          function();
          while (const Event* rest = parser_.peek()) {
            if (!rest->start) break;
            unsupported(name);  // Java names the mapsym, not the tag it drops
            parser_.discard_subtree();
          }
        } else if (what == "labelsym") {
          label_symbol();
        } else if (what == "symbol") {
          data_symbol(ns);
        } else {
          // An equate or any other symbol: Java expects the mapsym's end here and fails.
          while (const Event* rest = parser_.peek()) {
            if (!rest->start) break;
            discard_unsupported();
          }
        }
        parser_.end(mapsym);
      } else {
        unsupported(name);
        parser_.discard_subtree();
      }
    }
    if (!symbols) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
    parser_.end(*symbols);
  }

  void label_symbol() {
    const Event sym = parser_.start({"labelsym"});
    const std::string* name = sym.attribute("name");
    parser_.end(sym);
    const Event addr = parser_.start({"addr"});
    try {
      const Located at = restore(addr);
      const std::string n = name != nullptr ? *name : std::string();
      auto made = try_apply("create_label", {{"address", Value::text(item(at.at))}, {"name", Value::text(n)}, {"source", Value::text("imported")}});
      if (!made) throw failure("ghidra.util.exception.InvalidInputException", made.error());
      (void)try_apply("set_primary", {{"address", Value::text(item(at.at))}, {"name", Value::text(n)}});
      parser_.end(addr);
      while (const Event* rest = parser_.peek()) {
        if (!rest->start) break;
        discard_unsupported();
      }
    } catch (const JavaError& e) {
      if (e.type != "ghidra.util.xml.XmlParseException" && e.type != "ghidra.util.exception.InvalidInputException") throw;
      log_.append_exception(e);
    }
  }

  void data_symbol(std::optional<std::int64_t> ns) {
    const Event sym = parser_.start({"symbol"});
    const std::string* name = sym.attribute("name");
    const std::optional<Type> type = type_tag();
    const bool read_only = sym.has("readonly");
    parser_.end(sym);
    const Event addr = parser_.start({"addr"});
    std::optional<Located> at;
    try {
      at = restore(addr);
      const std::string n = name != nullptr ? *name : std::string();
      create_preferred(at->at, n, ns.value_or(0));
      const std::uint64_t length = static_cast<std::uint64_t>(at->size);
      if (length == 0 || !in_memory(at->at, length)) {
        // A zero-filled block named after the program, writable unless read-only.
        auto block = try_apply("block_from_runs", {{"name", Value::text(program_name_)},
                                                   {"address", Value::text(item(at->at))},
                                                   {"length", Value::integer(at->size)},
                                                   {"fill", Value::integer(0)},
                                                   {"flags", Value::integer(detail::kRead | (read_only ? 0 : detail::kWrite))}});
        if (!block) {
          if (block.error().message.find("already exists") != std::string::npos) {
            log_.append("Attempted to allocate overlapping memory block for data: " + (type ? type->display_name : std::string("null")) + " at address: " +
                        at->at.str());
            throw failure("ghidra.program.model.mem.MemoryConflictException", block.error());
          }
          throw failure("java.lang.IllegalArgumentException", block.error());
        }
      }
      if (!type) throw JavaError("java.lang.IllegalArgumentException", "Data type must not be null");
      auto data = try_apply("create_data", {{"address", Value::text(item(at->at))}, {"type", Value::text(type->path)}, {"length", Value::integer(at->size)}});
      if (!data) throw failure("ghidra.program.model.util.CodeUnitInsertionException", data.error());
    } catch (const JavaError& e) {
      if (e.type == "java.lang.NullPointerException" || e.type == kXmlException) throw;
      log_.append_exception(e);
    }
    parser_.end(addr);
    while (const Event* rest = parser_.peek()) {
      if (!rest->start) break;
      discard_unsupported();
    }
  }

  /// SymbolUtilities.createPreferredLabelOrFunctionSymbol, then setPrimary: the symbol of the
  /// name there in the namespace, or a global one of it moved into the namespace, or a new
  /// label; none (and Java's NullPointerException) where a global one would repeat a name.
  void create_preferred(const xml::XmlAddress& at, const std::string& name, std::int64_t ns) {
    if (!at.space->is_memory()) throw JavaError("java.lang.IllegalArgumentException", "expected memory address");
    const AddressValue a{at.space->name, at.offset};
    const auto primary = [&]() {
      (void)try_apply("set_primary", {{"address", Value::text(item(at))}, {"name", Value::text(name)}, {"namespace_id", Value::integer(ns)}});
    };
    const std::vector<ProgramSink::SymbolInfo> here = sink_.symbols_at(a);
    for (const ProgramSink::SymbolInfo& s : here) {
      if (s.name == name && s.parent == ns) return primary();
    }
    if (ns == 0) {
      for (const ProgramSink::SymbolInfo& s : here) {
        if (s.name == name) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.symbol.Symbol.setPrimary()\" because \"createdSymbol\" is null");
      }
    } else {
      for (const ProgramSink::SymbolInfo& s : here) {
        if (s.name == name && s.parent == 0) {
          (void)try_apply("move", {{"address", Value::text(item(at))}, {"name", Value::text(name)}, {"namespace_id", Value::integer(0)}, {"to_namespace_id", Value::integer(ns)}});
          return primary();
        }
      }
    }
    auto made = try_apply("create_label", {{"address", Value::text(item(at))}, {"name", Value::text(name)}, {"namespace_id", Value::integer(ns)},
                                           {"source", Value::text("imported")}});
    if (!made) throw failure("ghidra.util.exception.InvalidInputException", made.error());
    (void)try_apply("set_primary", {{"address", Value::text(item(at))}, {"name", Value::text(name)}, {"namespace_id", Value::integer(ns)}});
  }

  // --- functions (DecompileDebugFunctionManager) --------------------------------------------------

  void function() {
    const Event fe = parser_.start({"function"});
    const std::string* fname = fe.attribute("name");
    const std::string name = fname != nullptr ? *fname : std::string();
    const bool no_return = fe.has("noreturn");
    std::optional<xml::XmlAddress> entry;
    std::optional<Event> localdb;
    bool created = false;
    while (const Event* next = parser_.peek()) {
      if (!next->start) break;
      const std::string tag = next->name;
      if (tag == "addr") {
        const Event a = parser_.start({"addr"});
        try {
          entry = restore(a).at;
          parser_.end(a);
          continue;
        } catch (const JavaError& e) {
          if (e.type != "ghidra.util.xml.XmlParseException") throw;
          log_.append_exception(e);
          // and on into the scope case, as Java's switch falls through
        }
      }
      if (tag == "addr" || tag == "scope") {
        const Event scope = parser_.start({"scope"});
        const Event parent = parser_.start({"parent"});
        const std::int64_t parent_id = decode_long(parent.attribute("id"));
        parser_.end(parent);
        const auto ns = scopes_.find(parent_id);
        created = make_function(name, entry, ns != scopes_.end() ? std::optional<std::int64_t>(ns->second) : std::nullopt);
        if (no_return) (void)try_apply("function_flag", {{"entry", Value::text(item(*entry))}, {"flag", Value::text("noreturn")}, {"on", Value::boolean(true)}});
        scope_tags(*entry);
        parser_.end(scope);
        if (!localdb) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
        parser_.end(*localdb);
      } else if (tag == "prototype") {
        prototype(entry, created, name);
      } else if (tag == "localdb") {
        localdb = parser_.start({"localdb"});  // ended after its scope
      } else {
        discard_unsupported();
      }
    }
    parser_.end(fe);
  }

  /// setFunctionNamespaceAndStorage: the function (its entry its body), custom storage, and a
  /// byte of memory named after it where there's none.
  bool make_function(const std::string& name, const std::optional<xml::XmlAddress>& entry, std::optional<std::int64_t> ns) {
    if (!entry) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.address.Address.getAddressSpace()\" because \"entryPoint\" is null");
    Value::Object fields{{"entry", Value::text(item(*entry))}, {"last", Value::text(item(*entry))}, {"name", Value::text(name)}};
    if (ns) fields.emplace_back("namespace_id", Value::integer(*ns));
    if (auto made = try_apply("function_create", std::move(fields)); !made) {
      log_.append_exception(failure(made.error().message.find("overlap") != std::string::npos ? "ghidra.program.database.function.OverlappingFunctionException"
                                                                                              : "ghidra.util.exception.InvalidInputException",
                                    made.error()));
      throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.listing.Function.setCustomVariableStorage(boolean)\" because \"createdFunction\" is null");  // setCustomVariableStorage on null
    }
    (void)try_apply("function_flag", {{"entry", Value::text(item(*entry))}, {"flag", Value::text("custom")}, {"on", Value::boolean(true)}});
    if (!in_memory(*entry, 1)) {
      if (auto block = try_apply("block_from_runs", {{"name", Value::text(name)}, {"address", Value::text(item(*entry))}, {"length", Value::integer(1)}, {"fill", Value::integer(0)}});
          !block) {
        log_.append_exception(failure("ghidra.program.model.mem.MemoryConflictException", block.error()));
      }
    }
    return true;
  }

  void scope_tags(const xml::XmlAddress& entry) {
    while (const Event* next = parser_.peek()) {
      if (!next->start) break;
      if (next->name == "symbollist") {
        const Event list = parser_.start({"symbollist"});
        variables(entry);
        parser_.end(list);
      } else {
        unsupported(next->name);
        parser_.discard_subtree();
      }
    }
  }

  /// findFunctionVariables: parameters (cat 0) at their storage, locals at their stack offsets;
  /// the parameters so far set after each, with custom storage.
  void variables(const xml::XmlAddress& entry) {
    Value::List params;
    try {
      while (const Event* next = parser_.peek()) {
        if (!next->start) break;
        const Event mapsym = parser_.start({"mapsym"});
        if (const Event* inner = parser_.peek(); inner != nullptr && inner->start && inner->name != "symbol") {
          // An equate (or any other) symbol, which Java fails on: logged and passed over.
          while (const Event* rest = parser_.peek()) {
            if (!rest->start) break;
            discard_unsupported();
          }
          parser_.end(mapsym);
          continue;
        }
        const Event sym = parser_.start({"symbol"});
        const bool param = decode_long(sym.attribute("cat")) == 0;
        const std::string* name = sym.attribute("name");
        const std::optional<Type> type = type_tag();
        parser_.end(sym);
        const Event addr = parser_.start({"addr"});
        const Located at = restore(addr);
        Value::Object v{{"name", Value::text(name != nullptr ? *name : std::string())}, {"type", Value::text(type ? type->path : std::string("undefined"))}};
        if (param) {
          if (at.at.space->is_stack()) {
            v.emplace_back("stack", Value::integer(static_cast<std::int64_t>(at.at.offset)));
          } else {
            const int size = type ? type->length : at.size;
            const program::Register* reg = language_.registers().at(at.at.space, at.at.offset, size);
            if (reg == nullptr) throw JavaError("ghidra.util.exception.InvalidInputException", "Invalid register storage: " + at.at.str());
            v.emplace_back("register", Value::text(reg->name));
          }
          v.emplace_back("source", Value::text("user"));
          params.push_back(Value::object(std::move(v)));
        } else {
          v.emplace_back("entry", Value::text(item(entry)));
          v.emplace_back("stack", Value::integer(static_cast<std::int32_t>(at.offset)));
          v.emplace_back("source", Value::text("imported"));
          if (auto r = try_apply("local_add", std::move(v)); !r) {
            throw JavaError(r.error().message.find("already exists") != std::string::npos ? "ghidra.util.exception.DuplicateNameException"
                                                                                          : "ghidra.util.exception.InvalidInputException",
                            r.error().message);
          }
        }
        parser_.end(addr);
        while (const Event* rest = parser_.peek()) {
          if (!rest->start) break;
          discard_unsupported();
        }
        parser_.end(mapsym);
        if (auto r = try_apply("function_update", {{"entry", Value::text(item(entry))},
                                                   {"params", Value::list(params)},
                                                   {"mode", Value::text("custom")},
                                                   {"force", Value::boolean(true)}});
            !r) {
          throw JavaError(r.error().message.find("Duplicate") != std::string::npos ? "ghidra.util.exception.DuplicateNameException"
                                                                                   : "ghidra.util.exception.InvalidInputException",
                          r.error().message);
        }
      }
    } catch (const JavaError& e) {
      if (e.type == kXmlException || e.type == "java.lang.NullPointerException" || e.type == "java.lang.IllegalArgumentException") throw;
      log_.append_exception(e);
    }
  }

  void prototype(const std::optional<xml::XmlAddress>& entry, bool created, const std::string& name) {
    const Event proto = parser_.start({"prototype"});
    try {
      if (!created || !entry) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.listing.Function.setCallingConvention(String)\" because \"createdFunction\" is null");
      const std::string* model = proto.attribute("model");
      if (auto r = try_apply("function_convention", {{"entry", Value::text(item(*entry))}, {"name", Value::text(model != nullptr ? *model : std::string())}}); !r) {
        throw failure("ghidra.util.exception.InvalidInputException", r.error());
      }
      // retrieveReturnType: <returnsym>'s <addr> passed over, then its type.
      const Event ret = parser_.start({"returnsym"});
      const Event addr = parser_.start({"addr"});
      parser_.end(addr);
      const std::optional<Type> type = type_tag();
      parser_.end(ret);
      (void)try_apply("function_return", {{"entry", Value::text(item(*entry))}, {"type", Value::text(type ? type->path : std::string("undefined"))}});
      if (const Event* inject = parser_.peek(); inject != nullptr && inject->start && inject->name == "inject") {
        parser_.start({"inject"});
        const std::string fixup = parser_.end().text;
        (void)try_apply("function_call_fixup", {{"entry", Value::text(item(*entry))}, {"name", Value::text(fixup)}});
        log_.append("Found an inject tag on the function: " + name);
      }
    } catch (const JavaError& e) {
      if (e.type != "ghidra.util.exception.InvalidInputException") throw;
      log_.append_exception(e);
    }
    while (const Event* rest = parser_.peek()) {
      if (rest->start == false) break;
      discard_unsupported();
    }
    parser_.end(proto);
  }

  // --- comments, strings and context -------------------------------------------------------------

  void comment() {
    const Event ce = parser_.start({"comment"});
    const std::string* kind = ce.attribute("type");
    std::string type;
    if (kind != nullptr && *kind == "user1") type = "EOL";
    else if (kind != nullptr && *kind == "user2") type = "PRE";
    else if (kind != nullptr && *kind == "user3") type = "POST";
    else if (kind != nullptr && *kind == "header") type = "PLATE";
    else throw JavaError("java.lang.IllegalArgumentException", "No enum constant ghidra.program.model.listing.CommentType.");
    parser_.discard_subtree("addr");  // the function's
    const Event addr = parser_.start({"addr"});
    try {
      const Located at = restore(addr);
      parser_.end(addr);
      parser_.start({"text"});
      const std::string text = parser_.end().text;
      // CodeUnit.setComment on the code unit there: none outside memory, Java's NullPointerException.
      if (!sink_.comment_unit({at.at.space->name, at.at.offset})) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.listing.CodeUnit.setComment(ghidra.program.model.listing.CommentType, String)\" because \"cu\" is null");
      (void)try_apply("comment", {{"address", Value::text(item(at.at))}, {"kind", Value::text(type)}, {"text", Value::text(text)}});
      parser_.end(ce);
    } catch (const JavaError& e) {
      if (e.type != "ghidra.util.xml.XmlParseException") throw;
      log_.append_exception(e);
    }
  }

  void string_bytes() {
    const Event se = parser_.start({"string"});
    const Event addr = parser_.start({"addr"});
    try {
      const Located at = restore(addr);
      parser_.end(addr);
      parser_.start({"bytes"});
      const std::string hex_text = without(without(trim(parser_.end().text), '\n'), ' ');
      const auto bytes = parse_hex(hex_text);
      if (!bytes) throw JavaError("java.lang.IllegalArgumentException", "Invalid hexadecimal string");
      Value::Bytes raw;
      for (const std::byte b : *bytes) raw.push_back(std::to_integer<std::uint8_t>(b));
      if (auto r = try_apply("write_bytes", {{"address", Value::text(item(at.at))}, {"hex", Value::bytes(std::move(raw))}}); !r) {
        throw failure("ghidra.program.model.mem.MemoryAccessException", r.error());
      }
    } catch (const JavaError& e) {
      if (e.type != "ghidra.util.xml.XmlParseException" && e.type != "java.lang.IllegalArgumentException" && e.type != "ghidra.program.model.mem.MemoryAccessException") throw;
      log_.append_exception(e);
    }
    parser_.end(se);
  }

  void context_points() {
    while (const Event* next = parser_.peek()) {
      if (!(next->start && next->name == "context_pointset")) break;
      const Event ce = parser_.start({"context_pointset"});
      try {
        const Located at = restore(ce);
        while (const Event* set = parser_.peek()) {
          if (!(set->start && set->name == "set")) break;
          const Event s = parser_.start({"set"});
          const std::string* reg = s.attribute("name");
          const std::string* val = s.attribute("val");
          if (reg == nullptr || val == nullptr || language_.registers().find(*reg) == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.program.model.lang.Register.getBaseRegister()\" because \"register\" is null");
          (void)try_apply("register_value", {{"address", Value::text(item(at.at))},
                                             {"end", Value::text(item(at.at))},
                                             {"register", Value::text(*reg)},
                                             {"value", Value::integer(decode_long(val))}});
          parser_.end(s);
        }
      } catch (const JavaError& e) {
        if (e.type != "ghidra.util.xml.XmlParseException") throw;
        log_.append_exception(e);
      }
      parser_.end(ce);
    }
    while (const Event* next = parser_.peek()) {
      if (!(next->start && next->name == "tracked_pointset")) break;
      discard_unsupported();
    }
  }

  PullParser& parser_;
  xml::XmlLog& log_;
  ProgramSink& sink_;
  const Language& language_;
  const compat::Profile& profile_;
  std::string program_name_;
  xml::Addresses addresses_;
  std::map<std::int64_t, std::int64_t> scopes_;
  std::vector<std::pair<Key, Type>> types_;
  std::optional<std::int64_t> id_holder_;
  int chunks_ = 0;
  std::vector<std::shared_ptr<std::vector<std::byte>>> held_;
};

class DebugXmlLoader final : public Loader {
 public:
  std::string_view name() const override { return kName; }
  Tier tier() const override { return Tier::SpecializedTarget; }
  int tier_priority() const override { return 50; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& env) const override {
    // The root first, so other XML doesn't pay for a parse: a dump, or a decompiler data test.
    const std::string root = root_element(provider.bytes());
    if (root != "xml_savefile" && root != "decompilertest") return {};
    std::optional<ProgramInfo> info;
    try {
      info = program_info(xml::parse(provider.bytes()));
    } catch (const JavaError&) {
      return {};
    }
    if (!info) return {};
    const lang::LanguageDescription* d = env.languages.find(info->language);
    if (d == nullptr) return {};
    std::vector<LoadSpec> out;
    for (const lang::CompilerSpecRef& c : d->compiler_specs) {
      if (c.id == info->compiler) out.push_back({std::string(kName), 0, d->id, c.id, true, true});
    }
    if (out.empty() && root == "decompilertest" && !info->compiler.empty()) {
      // A data test names its compiler spec as the decompiler's tests do ("win"): the one whose id
      // starts so, if there's one.
      const auto starts = [&](const lang::CompilerSpecRef& c) { return c.id.starts_with(info->compiler); };
      if (std::ranges::count_if(d->compiler_specs, starts) == 1) {
        const auto c = std::ranges::find_if(d->compiler_specs, starts);
        out.push_back({std::string(kName), 0, d->id, c->id, true, true});
      }
    }
    return out;
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    auto doc = xml::parse(request.provider.bytes());
    const std::optional<ProgramInfo> info = program_info(doc);
    if (!info) return fail(Errc::Parse, "The loaded list must not be empty");
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.format = std::string(kName);
    if (info->offset) {
      const xml::Addresses addresses(request.language.addresses());
      if (const auto a = addresses.get(*info->offset); a && a->space == &addresses.default_space()) identity.image_base = a->offset;
    }
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    PullParser parser(doc);
    xml::XmlLog log;
    Reader reader(parser, log, **sink, request.language, request.environment.profile, request.program_name);
    std::optional<std::string> failed;
    try {
      if (root_element(request.provider.bytes()) == "decompilertest") {
        reader.read_test();
      } else {
        reader.read();
      }
    } catch (const JavaError& e) {
      // doImportWork: the LoadException's message is the exception's; a parse error is "File read error."
      failed = e.type.starts_with("org.xml.sax") || e.type == "java.io.IOException" ? std::string("File read error.") : std::string(e.what());
    }
    for (const std::string& line : log.log().lines()) request.log.append(line);
    if (failed) return fail(Errc::Parse, *failed);
    return {};
  }
};

}  // namespace

const Loader& detail::debug_xml_loader() {
  static const DebugXmlLoader loader;
  return loader;
}

}  // namespace geryon::loaders
