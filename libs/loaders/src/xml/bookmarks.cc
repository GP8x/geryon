// BookmarksXmlMgr: BOOKMARKS' bookmarks, set as BookmarkManager.setBookmark sets them.

#include "sections.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

JavaError sax(std::string message) { return JavaError("org.xml.sax.SAXParseException", std::move(message)); }

const Event& must(const Event* e) {
  if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
  return *e;
}

void read_bookmark(Context& ctx, const Event& e) {
  PullParser& parser = *ctx.parser;
  const bool overwrite = !ctx.options.add_to || ctx.options.overwrite_bookmarks;
  const std::string* text = e.attribute("ADDRESS");
  if (text == nullptr) throw sax("ADDRESS attribute missing for BOOKMARK element");
  const auto at = ctx.addresses.parse(text);
  if (!at) throw JavaError("ghidra.program.model.address.AddressFormatException", "Incompatible Bookmark Address: " + *text);
  const std::string* type_text = e.attribute("TYPE");
  const std::string* category_text = e.attribute("CATEGORY");
  const std::string* comment_text = e.attribute("DESCRIPTION");
  const std::string type = type_text != nullptr ? *type_text : "Note";
  const std::string category = category_text != nullptr ? *category_text : "";
  const std::string comment = comment_text != nullptr ? *comment_text : "";
  try {
    const bool has = ctx.sink.has_bookmark({at->space->name, at->offset}, type, category);
    if (overwrite || !has) {
      ctx.apply("bookmark", {{"address", Value::text(at->item())}, {"type", Value::text(type)}, {"category", Value::text(category)}, {"comment", Value::text(comment)}});
    }
    if (!overwrite && has) ctx.log.append("Conflicting '" + type + "' BOOKMARK ignored at: " + at->str());
  } catch (const JavaError& ex) {
    ctx.log.append_exception(ex);
    (void)parser.discard_subtree(e);
    return;
  }
  const Event& end = must(parser.next());
  if (end.start || end.name != "BOOKMARK") throw sax("Expected BOOKMARK end tag");
}

}  // namespace

void read_bookmarks(Context& ctx) {
  PullParser& parser = *ctx.parser;
  const Event* e = &must(parser.next());
  if (!e->start || e->name != "BOOKMARKS") throw sax("Expected BOOKMARKS start tag");
  e = &must(parser.next());
  while (e->name == "BOOKMARK") {
    read_bookmark(ctx, *e);
    e = &must(parser.next());
  }
  if (e->start || e->name != "BOOKMARKS") throw sax("Expected BOOKMARK element or BOOKMARKS end tag");
}

}  // namespace geryon::loaders::xml
