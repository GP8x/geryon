// ExtEntryPointXmlMgr and ExternalLibXmlMgr: PROGRAM_ENTRY_POINTS' addresses made entry
// points, and EXT_LIBRARY_TABLE's paths given to libraries that have none.

#include "../items.hh"
#include "sections.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

const Event& must(const Event* e) {
  if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
  return *e;
}

/// processExternalLib: a path for a library that has none (setExternalPath), none made without one.
void read_library(Context& ctx, const Event& e) {
  const std::string* name = e.attribute("NAME");
  const std::string* path = e.attribute("PATH");
  // getExternalLibraryPath first, whatever the path is.
  const auto library = name != nullptr ? ctx.sink.library_named(*name) : std::nullopt;
  if (path == nullptr || path->empty()) return;
  if (library && library->path && !library->path->empty()) return;
  if (name == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.equals(Object)\" because \"libraryName\" is null");
  // <EXTERNAL> is ignored with a warning to the application log only.
  if (*name == "<EXTERNAL>") return;
  if (!path->starts_with("/")) throw JavaError("ghidra.util.exception.InvalidInputException", "Absolute path must begin with '/'");
  // A namespace or class of the name in global is a DuplicateNameException, swallowed.
  if (!library && ctx.sink.namespace_named(0, *name)) return;
  changeset::Item item = detail::item("external_library", {{"name", Value::text(*name)}, {"path", Value::text(*path)}});
  item.source = changeset::Source::User;
  if (auto r = ctx.sink.apply(std::move(item)); !r) throw JavaError("ghidra.util.exception.InvalidInputException", r.error().message);
}

}  // namespace

void read_entry_points(Context& ctx) {
  PullParser& parser = *ctx.parser;
  (void)parser.next();
  while (must(parser.peek()).name == "PROGRAM_ENTRY_POINT") {
    const Event& e = *parser.next();
    const std::string* text = e.attribute("ADDRESS");
    const auto at = ctx.addresses.parse(text);
    if (!at) throw JavaError("ghidra.program.model.address.AddressFormatException", "Incompatible Entry Point Address: " + (text != nullptr ? *text : "null"));
    try {
      if (!at->space->is_memory()) throw JavaError("java.lang.IllegalArgumentException", "Entry point address must be memory address");
      ctx.apply("entry_point", {{"address", Value::text(at->item())}});
    } catch (const JavaError& ex) {
      ctx.log.append_exception(ex);
    }
    (void)parser.next();
  }
  (void)parser.next();
}

void read_external_libraries(Context& ctx) {
  PullParser& parser = *ctx.parser;
  const Event& table = parser.start({"EXT_LIBRARY_TABLE"});
  while (must(parser.peek()).start) {
    const Event& e = parser.start({"EXT_LIBRARY"});
    try {
      read_library(ctx, e);
    } catch (const JavaError& ex) {
      ctx.log.append_exception(ex);
    }
    (void)parser.end(e);
  }
  (void)parser.end(table);
}

}  // namespace geryon::loaders::xml
