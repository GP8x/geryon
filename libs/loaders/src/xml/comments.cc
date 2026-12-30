// CommentsXmlMgr: COMMENTS' comments, each set on the code unit at its address, or merged
// into the comment there.

#include <array>

#include "sections.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

/// COMMENT_TAGS: the XML's tag for each CommentType, by the change set's name for it.
constexpr std::array<std::pair<std::string_view, std::string_view>, 5> kTags{
    {{"pre", "PRE"}, {"post", "POST"}, {"end-of-line", "EOL"}, {"plate", "PLATE"}, {"repeatable", "REPEATABLE"}}};

/// Listing.getCodeUnitAt: memory's, and only where a unit starts.
bool unit_at(Context& ctx, const XmlAddress& at) {
  const AddressValue a{at.space->name, at.offset};
  bool in_memory = false;
  for (const BlockInfo& b : ctx.sink.blocks()) in_memory = in_memory || b.contains(a);
  if (!in_memory) return false;
  const auto unit = ctx.sink.unit_containing(a);
  return !unit || unit->start == a;
}

void read_comment(Context& ctx, const Event& start) {
  PullParser& parser = *ctx.parser;
  const std::string* text = start.attribute("ADDRESS");
  const auto at = ctx.addresses.parse(text);
  if (!at) throw JavaError("ghidra.program.model.address.AddressFormatException", "Incompatible Comment Address: " + (text != nullptr ? *text : "null"));
  const Event* e = &start;
  try {
    const std::string* type = start.attribute("TYPE");
    std::optional<std::string_view> kind;
    for (const auto& [tag, name] : kTags) {
      if (type != nullptr && *type == tag) kind = name;
    }
    if (!kind) {
      ctx.log.append("Unknown comment type: " + (type != nullptr ? *type : "null"));
      (void)parser.discard_subtree(start);
      return;
    }
    e = parser.next();
    if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getText()\" because \"element\" is null");
    // A start's text is null (a COMMENT with something in it).
    const std::optional<std::string> comments = e->start ? std::nullopt : std::optional(e->text);
    if (!unit_at(ctx, *at)) return;
    const std::optional<std::string> current = ctx.sink.comment({at->space->name, at->offset}, std::string(*kind));
    const auto set = [&](const std::optional<std::string>& value) {
      ctx.apply("comment", {{"address", Value::text(at->item())}, {"kind", Value::text(std::string(*kind))}, {"text", value ? Value::text(*value) : Value{}}});
    };
    if (!current || current->empty()) {
      set(comments);
    } else {
      if (!comments) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"String.length()\" because \"str\" is null");
      if (current->find(*comments) == std::string::npos) {
        ctx.log.append("Merged " + *type + " comment at " + at->str());
        set(*current + "\n\n" + *comments);
      }
    }
  } catch (const JavaError& ex) {
    ctx.log.append_exception(ex);
    if (e != nullptr) (void)parser.discard_subtree(*e);
  }
}

}  // namespace

void read_comments(Context& ctx) {
  PullParser& parser = *ctx.parser;
  (void)parser.next();
  while (true) {
    const Event* e = parser.next();
    if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
    if (e->name != "COMMENT") break;
    if (e->start) read_comment(ctx, *e);
  }
}

}  // namespace geryon::loaders::xml
