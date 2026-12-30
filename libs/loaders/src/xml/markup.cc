// MarkupXmlMgr: MARKUP's references and equate references. Stack references are never read
// (ProgramInfo.shouldProcessStack is passed as ignoreStackReferences), nor manual operands.

#include <algorithm>
#include <cstdio>

#include "../items.hh"
#include "sections.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

constexpr std::string_view kAttribute = "ghidra.util.xml.XmlAttributeException";
constexpr std::string_view kFormat = "ghidra.program.model.address.AddressFormatException";

JavaError error(std::string_view type, std::string message) { return JavaError(std::string(type), std::move(message)); }
JavaError sax(std::string message) { return JavaError("org.xml.sax.SAXParseException", std::move(message)); }

std::string hex(std::int64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

bool in_memory(Context& ctx, const XmlAddress& at) {
  const AddressValue a{at.space->name, at.offset};
  for (const BlockInfo& b : ctx.sink.blocks()) {
    if (b.contains(a)) return true;
  }
  return false;
}

/// Listing.getCodeUnitAt: memory's, only where a unit starts.
std::optional<ProgramSink::UnitInfo> unit_at(Context& ctx, const XmlAddress& at, bool& found) {
  found = false;
  if (!in_memory(ctx, at)) return std::nullopt;
  const AddressValue a{at.space->name, at.offset};
  const auto unit = ctx.sink.unit_containing(a);
  if (unit && unit->start != a) return std::nullopt;
  found = true;
  return unit;
}

XmlAddress required(Context& ctx, const Event& e, const char* attribute, const std::string& element, const std::string& what) {
  const std::string* text = e.attribute(attribute);
  if (text == nullptr) throw error(kAttribute, std::string(attribute) + " attribute missing for " + element + " element");
  const auto at = ctx.addresses.parse(text);
  if (!at) throw error(kFormat, "Incompatible " + what + ": " + *text);
  return *at;
}

/// getDefaultRefType: a call's or a jump's flow between instructions, else DATA (an operand's own
/// reference type isn't worked out yet: DATA).
std::string default_ref_type(Context& ctx, const XmlAddress& from, const XmlAddress& to) {
  const auto source = ctx.sink.flow_type({from.space->name, from.offset});
  const auto target = ctx.sink.flow_type({to.space->name, to.offset});
  if (source && target && (source->find("CALL") != std::string::npos || source->find("JUMP") != std::string::npos)) return *source;
  return "DATA";
}

void memory_reference(Context& ctx, const Event& e, bool overwrite) {
  const XmlAddress from = required(ctx, e, "ADDRESS", "MEMORY_REFERENCE", "Memory Reference FROM Address");
  const XmlAddress to = required(ctx, e, "TO_ADDRESS", "MEMORY_REFERENCE", "Memory Reference TO Address");
  int op = -1;
  if (e.has("OPERAND_INDEX")) {
    op = parse_int(e.attribute("OPERAND_INDEX"));
    if (op < 0) throw error(kAttribute, "Illegal OPERAND_INDEX value [" + std::to_string(op) + "]");
  }
  const bool user = !e.has("USER_DEFINED") || parse_boolean(e.attribute("USER_DEFINED"));
  const bool primary = e.has("PRIMARY") && parse_boolean(e.attribute("PRIMARY"));
  const std::optional<XmlAddress> base = e.has("BASE_ADDRESS") ? ctx.addresses.parse(e.attribute("BASE_ADDRESS")) : std::nullopt;
  if (!overwrite) {
    for (const ProgramSink::ReferenceInfo& r : ctx.sink.references_from({from.space->name, from.offset})) {
      if (r.to == AddressValue{to.space->name, to.offset} && r.op == op) {
        ctx.log.append("Memory reference already existed from [" + from.str() + "] to [" + to.str() + "] on operand [" + std::to_string(op) + "]");
        return;
      }
    }
  }
  const std::string type = default_ref_type(ctx, from, to);
  const std::string source = user ? "user" : "default";
  Value::Object fields{{"from", Value::text(from.item())}, {"to", Value::text(to.item())}, {"op_index", Value::integer(op)}, {"type", Value::text(type)},
                       {"source", Value::text(source)}};
  if (base) {
    const auto base_of = [](const program::AddressSpace* s) { return s->is_overlay() ? s->overlay_base : s; };
    if (base_of(to.space) != base_of(base->space)) throw error("java.lang.IllegalArgumentException", "Address are in different spaces " + to.space->name + " != " + base->space->name);
    fields.emplace_back("offset", Value::integer(static_cast<std::int64_t>(to.offset - base->offset)));
    (void)ctx.try_apply("ref_offset", std::move(fields));
  } else {
    (void)ctx.try_apply("ref_memory", std::move(fields));
  }
  // SetPrimaryRefCmd, whose failure is quiet.
  (void)ctx.try_apply("ref_primary", {{"from", Value::text(from.item())}, {"to", Value::text(to.item())}, {"op_index", Value::integer(op)}, {"primary", Value::boolean(primary)}});
}

void external_reference(Context& ctx, const Event& e, bool overwrite) {
  const XmlAddress at = required(ctx, e, "ADDRESS", "EXT_LIBRARY_REFERENCE", "External Reference Address");
  const int op = e.has("OPERAND_INDEX") ? parse_int(e.attribute("OPERAND_INDEX")) : -1;
  const bool user = !e.has("USER_DEFINED") || parse_boolean(e.attribute("USER_DEFINED"));
  const std::string* library = e.attribute("LIB_PROG_NAME");
  const std::string* label = e.attribute("LIB_LABEL");
  const std::optional<XmlAddress> library_address = e.has("LIB_ADDR") ? ctx.addresses.get(*e.attribute("LIB_ADDR")) : std::nullopt;
  if (label == nullptr && !library_address) {
    ctx.log.append("External library reference for address " + at.str() + " does not have a label or an external address specified at " + std::to_string(e.line) +
                   ". External reference will not be created");
    return;
  }
  bool found = false;
  (void)unit_at(ctx, at, found);
  if (!found) {
    ctx.log.append("No codeunit at " + at.str());
    return;
  }
  for (const ProgramSink::ReferenceInfo& r : ctx.sink.references_from({at.space->name, at.offset})) {
    if (r.op != op || r.to.space != "EXTERNAL") continue;
    if (!overwrite) return;
    (void)ctx.try_apply("ref_remove", {{"from", Value::text(at.item())}, {"to", Value::text(r.to.space + ":" + hex(static_cast<std::int64_t>(r.to.offset)))}, {"op_index", Value::integer(op)}});
  }
  Value::Object fields{{"from", Value::text(at.item())},
                       {"library", Value::text(library != nullptr ? *library : "")},
                       {"label", Value::text(label != nullptr ? *label : "")},
                       {"op_index", Value::integer(op)},
                       {"type", Value::text("DATA")}};
  if (library_address) fields.emplace_back("address", Value::text(library_address->item()));
  changeset::Item item = detail::item("ref_external", std::move(fields));
  item.source = user ? changeset::Source::User : changeset::Source::Imported;
  // SetExternalRefCmd's failures are its status only.
  (void)ctx.sink.apply(std::move(item));
}

void equate_reference(Context& ctx, const Event& e, bool overwrite) {
  const XmlAddress at = required(ctx, e, "ADDRESS", "EQUATE_REFERENCE", "Equate Reference Address");
  const AddressValue a{at.space->name, at.offset};
  // Listing.isUndefined: memory no code unit holds.
  if (in_memory(ctx, at) && !ctx.sink.unit_containing(a)) {
    ctx.log.append("BAD EQUATE REFERENCE: defined code unit not found at " + at.str());
    return;
  }
  bool found = false;
  const auto unit = unit_at(ctx, at, found);
  if (!found) {
    ctx.log.append("No codeunit at " + at.str());
    return;
  }
  const std::string* name = e.attribute("NAME");
  int op = -1;
  std::vector<ProgramSink::ScalarInfo> scalars;
  if (e.has("OPERAND_INDEX")) {
    op = parse_int(e.attribute("OPERAND_INDEX"));
    if (op != -1 && unit && unit->instruction) {
      for (const ProgramSink::ScalarInfo& s : ctx.sink.scalars(a)) {
        if (s.op == op) scalars.push_back(s);
      }
      if (scalars.empty()) {
        ctx.log.append("BAD EQUATE REFERENCE: operand [" + std::to_string(op) + "] at address [" + at.str() + "] is not a scalar.");
        return;
      }
    }
  }
  // Scalar.getSignedValue: sign-extended from its width, whatever its signedness.
  const auto signed_value = [](const ProgramSink::ScalarInfo& s) {
    if (s.bits <= 0 || s.bits >= 64) return s.value;
    const int spare = 64 - s.bits;
    return static_cast<std::int64_t>(static_cast<std::uint64_t>(s.value) << spare) >> spare;
  };
  std::int64_t value = 0;
  if (e.has("VALUE")) {
    value = parse_long(e.attribute("VALUE"));
    bool matched = false;
    for (const ProgramSink::ScalarInfo& s : scalars) matched = matched || signed_value(s) == value;
    if (!matched) {
      ctx.log.append("BAD EQUATE REFERENCE: equate [" + (name != nullptr ? *name : "null") + "] value [0x" + hex(value) + "] does not match scalar on operand [" +
                     std::to_string(op) + "] at address [" + at.str() + "]");
      return;
    }
  } else if (!scalars.empty()) {
    value = signed_value(scalars.front());
  } else {
    ctx.log.append("BAD EQUATE REFERENCE: either the VALUE or OPERAND_INDEX must be specified");
    return;
  }
  const auto existing = name != nullptr ? ctx.sink.equate_value(*name) : std::nullopt;
  if (existing && *existing != value) {
    ctx.log.append("BAD EQUATE REFERENCE: equate [" + *name + "] value [0x" + hex(value) + "] conflicts with existing equate value [0x" + hex(*existing) + "].");
    return;
  }
  if (!existing) {
    const bool blank = name == nullptr || std::ranges::all_of(*name, [](char c) { return static_cast<unsigned char>(c) <= 0x20; });
    if (blank) {
      ctx.log.append("Invalid name for equate " + (name != nullptr ? *name : "null"));
      return;
    }
  }
  // Equate.addReference: what was on the operand gives way, overwrite or not.
  (void)overwrite;
  ctx.apply("equate_set", {{"address", Value::text(at.item())}, {"op_index", Value::integer(op)}, {"value", Value::integer(value)}, {"name", Value::text(*name)}});
}

}  // namespace

void read_markup(Context& ctx) {
  PullParser& parser = *ctx.parser;
  const bool overwrite = !ctx.options.add_to || ctx.options.overwrite_references;
  const Event* e = parser.next();
  if (e == nullptr || !e->start || e->name != "MARKUP") throw sax("Expected MARKUP start tag");
  e = parser.next();
  while (e != nullptr && e->start) {
    const std::string tag = to_upper(e->name);
    try {
      if (tag == "MEMORY_REFERENCE") {
        memory_reference(ctx, *e, overwrite);
      } else if (tag == "EXT_LIBRARY_REFERENCE") {
        if (ctx.options.external_libraries) external_reference(ctx, *e, overwrite);
      } else if (tag == "EQUATE_REFERENCE") {
        equate_reference(ctx, *e, overwrite);
      } else if (tag != "STACK_REFERENCE" && tag != "MANUAL_OPERAND" && tag != "MANUAL_INSTRUCTION") {
        throw sax("Unexpected XML tag: " + tag);
      }
    } catch (const JavaError& ex) {
      if (ex.type == "org.xml.sax.SAXParseException") throw;
      ctx.log.append_exception(ex);
    }
    e = parser.next();
    if (e == nullptr || e->start || !equals_ignore_case(e->name, tag)) throw sax("Expected " + tag + " end tag");
    e = parser.next();
  }
  if (e == nullptr || e->name != "MARKUP") throw sax("Expected MARKUP end tag");
}

}  // namespace geryon::loaders::xml
