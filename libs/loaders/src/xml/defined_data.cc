// DefinedDataXmlMgr: DATA's items, each made with Listing.createData once what data was in
// its way is cleared; a type equivalent to what's there already is no conflict.

#include <array>

#include "sections.hh"
#include "xml_types.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

bool in_memory(Context& ctx, const XmlAddress& at) {
  const AddressValue a{at.space->name, at.offset};
  for (const BlockInfo& b : ctx.sink.blocks()) {
    if (b.contains(a)) return true;
  }
  return false;
}

/// DataTypeInstance.getDataTypeInstance's length: a function definition's as a pointer to it, a
/// dynamic type's as given (none without), the rest their own.
std::optional<int> instance_length(Context& ctx, const TypeRef& dt, int size) {
  if (dt.kind == TypeRef::Kind::Function) return ctx.sink.pointer_size();
  if (dt.dynamic) return size > 0 ? std::optional(size) : std::nullopt;
  if (dt.length < 0) return std::nullopt;
  return dt.length;
}

/// clearExistingData: defined data starting in the item's range goes, unless an instruction does.
void clear_existing(Context& ctx, const XmlAddress& at, int size, const TypeRef& dt) {
  const auto length = instance_length(ctx, dt, size);
  if (!length) return;
  if (*length == 0) throw JavaError("java.lang.IllegalArgumentException", "Start address must be less than or equal to end address");
  const auto max = add_no_wrap(at, *length - 1);
  if (!max) throw JavaError("ghidra.program.model.address.AddressOutOfBoundsException", max.error());
  bool clear = false;
  for (const ProgramSink::UnitInfo& u : ctx.sink.units_in({at.space->name, at.offset}, {max->space->name, max->offset})) {
    if (u.instruction) return;
    clear = true;
  }
  if (clear) ctx.apply("clear", {{"address", Value::text(at.item())}, {"end", Value::text(max->item())}});
}

/// DisplaySettingsHandler.readSettings onto the data's instance settings.
void read_settings(Context& ctx, const Event& e, const XmlAddress& at) {
  const auto set = [&](const char* name, std::int64_t value) {
    ctx.apply("data_setting", {{"address", Value::text(at.item())}, {"name", Value::text(name)}, {"value", Value::integer(value)}});
  };
  static constexpr std::array<std::string_view, 5> kFormats{"hex", "decimal", "binary", "octal", "char"};
  if (const std::string* format = e.attribute("FORMAT")) {
    for (std::size_t i = 0; i < kFormats.size(); ++i) {
      if (*format == kFormats[i]) set("format", static_cast<std::int64_t>(i));
    }
  }
  if (e.has("ZERO_PAD")) set("padded", parse_boolean(e.attribute("ZERO_PAD")) ? 1 : 0);
  if (e.has("ENDIAN")) set("endian", *e.attribute("ENDIAN") == "big" ? 2 : 1);
  if (e.has("SHOW_TERMINATOR")) set("terminated", parse_boolean(e.attribute("SHOW_TERMINATOR")) ? 1 : 0);
}

}  // namespace

void read_defined_data(Context& ctx) {
  PullParser& parser = *ctx.parser;
  const bool overwrite = !ctx.options.add_to || ctx.options.overwrite_data;
  int skipped = 0;
  (void)parser.next();
  while (true) {
    const Event* next = parser.next();
    if (next == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
    if (next->name != "DEFINED_DATA") break;
    const Event& e = *next;
    const std::string* address = e.attribute("ADDRESS");
    if (address == nullptr) {
      ctx.log.append("Defined data: address not specified.");
      (void)parser.discard_subtree(e);
      continue;
    }
    const auto at = ctx.addresses.parse(address);
    if (!at) {
      ctx.log.append("Defined data: invalid address " + *address);
      (void)parser.discard_subtree(e);
      continue;
    }
    const std::string* name = e.attribute("DATATYPE");
    const std::string category = e.has("DATATYPE_NAMESPACE") ? category_path(e.attribute("DATATYPE_NAMESPACE")) : "/";
    const int size = e.has("SIZE") ? parse_int(e.attribute("SIZE")) : -1;
    const std::optional<TypeRef> dt = parse_data_type(ctx, name, category, size);
    if (!dt) {
      ctx.log.append("Defined data: unknown datatype: " + (name != nullptr ? *name : "null") + " in category: " + category);
      (void)parser.discard_subtree(e);
      continue;
    }
    if (!in_memory(ctx, *at)) {
      ++skipped;
      (void)parser.discard_subtree(e);
      continue;
    }
    try {
      if (overwrite) clear_existing(ctx, *at, size, *dt);
      Value::Object fields{{"address", Value::text(at->item())}, {"type", Value::text(dt->text)}};
      if (size > 0) fields.emplace_back("length", Value::integer(size));
      if (auto r = ctx.try_apply("create_data", std::move(fields)); !r) {
        // CodeUnitInsertionException: quiet where data of an equivalent type is already there.
        const auto there = ctx.sink.unit_containing({at->space->name, at->offset});
        const bool same = there && !there->instruction && there->start == AddressValue{at->space->name, at->offset} && there->data_path == dt->path_name;
        if (!same) ctx.log.append(r.error().message);
        (void)parser.discard_subtree(e);
        continue;
      }
      if (const Event* p = parser.peek(); p != nullptr && p->name == "DISPLAY_SETTING") {
        read_settings(ctx, *parser.next(), *at);
        (void)parser.next();
      }
      if (const Event* p = parser.peek(); p != nullptr && p->name == "DISPLAY_SETTINGS") {
        read_settings(ctx, *parser.next(), *at);
        (void)parser.next();
      }
      if (const Event* p = parser.peek(); p != nullptr && p->name == "TYPEINFO_CMT") (void)parser.discard_subtree("TYPEINFO_CMT");
    } catch (const JavaError& ex) {
      ctx.log.append_exception(ex);
      (void)parser.discard_subtree(e);
      continue;
    }
    (void)parser.end(e);
  }
  if (skipped != 0) ctx.log.append("Skipped " + std::to_string(skipped) + " Data elements where no memory was defined");
}

}  // namespace geryon::loaders::xml
