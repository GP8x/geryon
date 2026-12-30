// EquatesXmlMgr: EQUATES' equates, made as EquateTable.createEquate makes them. Java's
// manager reads token by token without checking the structure, so this one does the same.

#include <cstdio>

#include "sections.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

const Event& peek(PullParser& parser) {
  const Event* e = parser.peek();
  if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
  return *e;
}

std::string hex(std::int64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

void read_equate(Context& ctx) {
  PullParser& parser = *ctx.parser;
  if (!peek(parser).start) {
    // Java returns without consuming the end tag, so its group loop sees it again for ever.
    throw JavaError("java.lang.IllegalStateException", "Line #" + std::to_string(parser.line_number()) +
                                                           " - an EQUATE end tag where an EQUATE was expected: Ghidra's import never finishes on this file");
  }
  const Event& e = *parser.next();
  const std::string* name = e.attribute("NAME");
  const std::int64_t value = parse_long(e.attribute("VALUE"));
  try {
    if (name == nullptr) throw JavaError("ghidra.util.exception.InvalidInputException", "Name is null");
    if (auto r = ctx.try_apply("equate_define", {{"name", Value::text(*name)}, {"value", Value::integer(value)}}); !r) {
      if (const auto previous = ctx.sink.equate_value(*name)) {
        // DuplicateNameException: a different value is logged, the same one isn't.
        if (*previous != value) {
          ctx.log.append("Cannot create equate [" + *name + "] with value [" + hex(value) + "]; previously defined with value [" + hex(*previous) + "]");
        }
      } else {
        throw JavaError("ghidra.util.exception.InvalidInputException", r.error().message);
      }
    }
  } catch (const JavaError& ex) {
    ctx.log.append_exception(ex);
  }
  // The equate's comments are read past, not kept.
  if (peek(parser).name == "REGULAR_CMT") {
    (void)parser.next();
    (void)parser.next();
  }
  if (peek(parser).name == "REPEATABLE_CMT") {
    (void)parser.next();
    (void)parser.next();
  }
  (void)parser.next();
}

void read_group(Context& ctx) {
  PullParser& parser = *ctx.parser;
  (void)parser.next();
  while (true) {
    const std::string& name = peek(parser).name;
    if (name == "DISPLAY_SETTINGS" || name == "REGULAR_CMT" || name == "REPEATABLE_CMT" || name == "BIT_MASK") {
      (void)parser.next();
      (void)parser.next();
      continue;
    }
    if (name != "EQUATE") break;
    read_equate(ctx);
  }
  (void)parser.next();
}

}  // namespace

void read_equates(Context& ctx) {
  PullParser& parser = *ctx.parser;
  (void)parser.next();
  while (true) {
    const Event* p = parser.peek();
    if (p == nullptr || p->name != "EQUATE_GROUP") break;
    read_group(ctx);
  }
  (void)parser.next();
}

}  // namespace geryon::loaders::xml
