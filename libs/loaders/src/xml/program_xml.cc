#include "program_xml.hh"

#include <algorithm>
#include <ctime>

#include "../items.hh"
#include "sections.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

using changeset::Value;

namespace {

/// OldLanguageMappingService.processXmlLanguageString: "language:cspec", split at the last colon,
/// the language looked up (none: "Language not found") and a cspec it doesn't have replaced by
/// its default ("Compiler spec not found").
std::optional<std::pair<std::string, std::string>> language_pair(const std::string* s, const lang::LanguageRegistry& languages) {
  if (s == nullptr) return std::nullopt;
  const std::size_t i = s->rfind(':');
  if (i == std::string::npos || i == 0) return std::nullopt;  // lookupMagicString: nothing is registered
  const std::string id = s->substr(0, i), cspec = s->substr(i + 1);
  const lang::LanguageDescription* d = languages.find(id);
  if (d == nullptr || d->compiler_specs.empty()) return std::nullopt;
  if (std::ranges::any_of(d->compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == cspec; })) return std::pair{id, cspec};
  return std::pair{id, d->compiler_specs.front().id};
}

std::optional<std::string> attribute(const Event& e, std::string_view key) {
  const std::string* v = e.attribute(key);
  return v == nullptr ? std::nullopt : std::optional<std::string>(*v);
}

/// ProgramXmlMgr.getStandardName: the format names Ghidra's loaders give, from what a tool wrote.
std::string standard_name(const std::optional<std::string>& name) {
  if (!name) return "Unknown";
  const std::string lc = to_lower(*name);
  if (lc.find("portable executable") != std::string::npos && lc.find("(pe)") != std::string::npos) return "Portable Executable (PE)";
  if (lc.find("(elf)") != std::string::npos) return "Executable and Linking Format (ELF)";
  if (lc.find("dos executable") != std::string::npos) return "Old-style DOS Executable (MZ)";
  if (lc.find("new executable") != std::string::npos) return "New Executable (NE)";
  return *name;
}

/// new SimpleDateFormat("EEE MMM dd HH:mm:ss ZZZ yyyy").parse (parse_java_date): the millisecond.
std::optional<std::int64_t> parse_date(const std::optional<std::string>& text) {
  if (!text) return std::nullopt;
  return parse_java_date(*text);
}

}  // namespace

bool ProgramInfo::ida_pro() const { return normalized_tool && equals_ignore_case(*normalized_tool, "IDA-PRO"); }

std::optional<ProgramInfo> probe(std::shared_ptr<const Document> doc, const lang::LanguageRegistry& languages) {
  ProgramInfo info;
  PullParser parser(std::move(doc));
  if (const auto ver = parser.processing_instruction("program_dtd", "VERSION")) {
    if (const auto v = java_parse_int(*ver)) info.dtd_version = *v;  // else Msg.debug "Unable to parse DTD"
  }
  bool valid = false;
  while (parser.has_next()) {
    const Event& e = *parser.next();
    if (!e.start) continue;
    if (e.name == "PROGRAM") {
      valid = true;
      info.program_name = attribute(e, "NAME");
      info.exe_path = attribute(e, "EXE_PATH");
      info.exe_format = attribute(e, "EXE_FORMAT");
      info.image_base = attribute(e, "IMAGE_BASE");
    } else if (e.name == "INFO_SOURCE") {
      info.user = attribute(e, "USER");
      // setTool: an IDA-PRO tool is IDA's; a GHIDRA one isn't an external tool at all.
      info.tool = info.normalized_tool = attribute(e, "TOOL");
      if (info.tool && to_upper(*info.tool).starts_with("IDA-PRO")) {
        info.normalized_tool = "IDA-PRO";
      } else if (info.tool && to_upper(*info.tool).starts_with("GHIDRA")) {
        info.normalized_tool.reset();
      }
      info.timestamp = attribute(e, "TIMESTAMP");
      info.version = attribute(e, "VERSION");
    } else if (e.name == "PROCESSOR") {
      if (const auto pair = language_pair(e.attribute("LANGUAGE_PROVIDER"), languages)) {
        info.language = pair->first;
        info.compiler_spec = pair->second;
      } else {
        // getForCompilerTag: the first COMPILER start from here on, its NAME.
        std::optional<std::string> compiler;
        while (parser.has_next()) {
          const Event& c = *parser.next();
          if (c.start && c.name == "COMPILER") {
            compiler = attribute(c, "NAME");
            break;
          }
        }
        info.compiler_spec.reset();
        if (compiler) info.compiler_spec = info.ida_pro() && *compiler == "Visual C++" ? "windows" : *compiler;
      }
      info.processor_name = attribute(e, "NAME");
      info.family = attribute(e, "FAMILY");
      info.address_model = attribute(e, "ADDRESS_MODEL");
      info.endian = attribute(e, "ENDIAN");
      break;
    }
  }
  parser.dispose();
  if (!valid) return std::nullopt;
  return info;
}

std::vector<Option> xml_options(bool load_into) {
  std::vector<Option> out;
  for (const char* name : {"Memory Blocks", "Memory Contents", "Instructions", "Data", "Symbols", "Equates", "Comments", "Properties", "Bookmarks", "Trees",
                           "References", "Functions", "Registers", "Relocation Table", "Entry Points", "External Libraries"}) {
    out.push_back(Option::boolean(name, true));
  }
  if (load_into) {
    out.push_back(Option::boolean("Overwrite Memory Conflicts", false));
    for (const char* name : {"Overwrite Data Conflicts", "Overwrite Symbol Conflicts", "Overwrite Property Conflicts", "Overwrite Bookmark Conflicts",
                             "Overwrite Reference Conflicts"}) {
      out.push_back(Option::boolean(name, true));
    }
  }
  return out;
}

Result<XmlOptions> read_options(const std::vector<Option>& options) {
  XmlOptions o;
  for (const Option& option : options) {
    if (option.kind != Option::Kind::Boolean) return fail(Errc::InvalidArgument, "Invalid type for option: " + option.name);
    const bool v = option_bool(options, option.name, false);
    const std::string& n = option.name;
    bool* flag = n == "Memory Blocks"                 ? &o.memory_blocks
                 : n == "Memory Contents"              ? &o.memory_contents
                 : n == "Instructions"                 ? &o.instructions
                 : n == "Data"                         ? &o.data
                 : n == "Symbols"                      ? &o.symbols
                 : n == "Equates"                      ? &o.equates
                 : n == "Comments"                     ? &o.comments
                 : n == "Properties"                   ? &o.properties
                 : n == "Bookmarks"                    ? &o.bookmarks
                 : n == "Trees"                        ? &o.trees
                 : n == "References"                   ? &o.references
                 : n == "Functions"                    ? &o.functions
                 : n == "Registers"                    ? &o.registers
                 : n == "Relocation Table"             ? &o.relocations
                 : n == "Entry Points"                 ? &o.entry_points
                 : n == "External Libraries"           ? &o.external_libraries
                 : n == "Overwrite Memory Conflicts"   ? &o.overwrite_memory
                 : n == "Overwrite Data Conflicts"     ? &o.overwrite_data
                 : n == "Overwrite Symbol Conflicts"   ? &o.overwrite_symbols
                 : n == "Overwrite Property Conflicts" ? &o.overwrite_properties
                 : n == "Overwrite Bookmark Conflicts" ? &o.overwrite_bookmarks
                 : n == "Overwrite Reference Conflicts" ? &o.overwrite_references
                                                        : nullptr;
    if (flag == nullptr) return fail(Errc::InvalidArgument, "Unknown option: " + n);
    *flag = v;
  }
  return o;
}

void XmlLog::append(std::string message) {
  const int line = parser_ != nullptr ? parser_->line_number() : 0;
  log_.append(line > 0 ? "Line #" + std::to_string(line) + " - " + message : std::move(message));
}

void XmlLog::append_exception(const JavaError& e) {
  // stackTraceToString: the message on its own line, then printStackTrace: toString, the frames
  // (left out), and a cause's "Caused by:" line.
  std::string text = std::string(e.what()).empty() ? std::string() : std::string(e.what()) + "\n";
  text += e.to_string() + "\n";
  log_.append(std::move(text));
}

changeset::Value Context::apply(std::string op, Value::Object fields, std::string_view type) {
  auto r = try_apply(std::move(op), std::move(fields));
  if (!r) throw JavaError(std::string(type), r.error().message);
  return std::move(*r);
}

Result<changeset::Value> Context::try_apply(std::string op, Value::Object fields) {
  return sink.apply(detail::item(std::move(op), std::move(fields)));
}

void read_program(Context& ctx, std::shared_ptr<const Document> doc, const std::function<std::shared_ptr<const Document>()>& reparse) {
  const ProgramInfo& info = ctx.info;
  if (!ctx.options.add_to) {
    // A fresh program has no blocks; its default tree goes.
    (void)ctx.try_apply("tree_remove", {{"name", Value::text("Program Tree")}});
  }
  if (info.old_xml()) {
    ctx.log.log().append("File is old 2.0 XML which is no longer supported!");
    return;
  }
  PullParser parser(std::move(doc));
  ctx.parser = &parser;
  ctx.log.set_parser(&parser);
  if (!ctx.options.add_to) {
    ctx.apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text("Executable Format")}, {"type", Value::text("string")},
                             {"value", Value::text(standard_name(info.exe_format))}});
    if (info.exe_path) {
      ctx.apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text("Executable Location")}, {"type", Value::text("string")},
                               {"value", Value::text(*info.exe_path)}});
    }
    // Date Created: from INFO_SOURCE's TIMESTAMP, January 1 1970 where it won't parse.
    ctx.apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text("Date Created")}, {"type", Value::text("date")},
                             {"value", Value::text(std::to_string(parse_date(info.timestamp).value_or(0)))}});
  }
  bool second_pass = false;
  const Event& program_start = parser.start({"PROGRAM"});
  try {
    while (parser.has_next() && parser.peek()->start) {
      const std::string name = parser.peek()->name;
      const XmlOptions& o = ctx.options;
      if (name == "DATATYPES" && o.data) {
        read_data_types(ctx);
      } else if (name == "MEMORY_MAP" && o.memory_blocks) {
        read_memory_map(ctx);
      } else if (name == "REGISTER_VALUES" && o.registers) {
        read_register_values(ctx);
      } else if (name == "CODE" && o.instructions) {
        read_code(ctx);
      } else if (name == "DATA" && o.data) {
        read_defined_data(ctx);
      } else if (name == "EQUATES" && o.equates) {
        read_equates(ctx);
      } else if (name == "COMMENTS" && o.comments) {
        read_comments(ctx);
      } else if (name == "PROPERTIES" && o.properties) {
        read_properties(ctx);
      } else if (name == "BOOKMARKS" && o.bookmarks) {
        read_bookmarks(ctx);
      } else if (name == "PROGRAM_TREES" && o.trees) {
        read_program_trees(ctx);
      } else if (name == "PROGRAM_ENTRY_POINTS" && o.entry_points) {
        read_entry_points(ctx);
      } else if (name == "RELOCATION_TABLE" && o.relocations) {
        read_relocations(ctx);
      } else if (name == "SYMBOL_TABLE" && o.symbols) {
        second_pass = read_symbols(ctx);
      } else if (name == "FUNCTIONS" && o.functions) {
        read_functions(ctx);
      } else if (name == "MARKUP" && o.references) {
        read_markup(ctx);
      } else if (name == "EXT_LIBRARY_TABLE" && o.external_libraries) {
        read_external_libraries(ctx);
      } else {
        (void)parser.discard_subtree(name);
      }
    }
    (void)parser.end(program_start);
  } catch (...) {
    parser.dispose();
    ctx.parser = nullptr;
    throw;
  }
  parser.dispose();
  if (second_pass) {
    PullParser again(reparse());
    ctx.parser = &again;
    ctx.log.set_parser(&again);
    while (again.has_next()) {
      const std::string name = again.peek()->name;
      if (name == "PROGRAM") {
        (void)again.next();
      } else if (ctx.options.symbols && name == "SYMBOL_TABLE") {
        read_symbols_pass2(ctx);
      } else {
        (void)again.discard_subtree(name);
      }
    }
    again.dispose();
  }
  ctx.parser = nullptr;
  if (!ctx.options.add_to) (void)ctx.try_apply("tree_create", {{"name", Value::text("Program Tree")}, {"if_none", Value::boolean(true)}});
  if (ctx.options.instructions) {
    // markProgramAnalyzed: a new import's reset takes these away again.
    ctx.apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text("Analyzed")}, {"type", Value::text("boolean")},
                             {"value", Value::text("true")}});
    ctx.apply("option_set", {{"list", Value::text("Program Information")}, {"name", Value::text("Should Ask To Analyze")}, {"type", Value::text("boolean")},
                             {"value", Value::text("false")}});
  }
}

}  // namespace geryon::loaders::xml
