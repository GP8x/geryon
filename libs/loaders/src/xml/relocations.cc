// RelocationTableXmlMgr: RELOCATION_TABLE's entries, each recorded as RelocationTable.add
// takes it, its original bytes as the XML gives them or none.

#include <array>
#include <sstream>

#include "sections.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

// Relocation.Status, and which keep the original bytes.
struct Status {
  std::string_view name;
  bool has_bytes;
};
constexpr std::array<Status, 7> kStatuses{{{"UNKNOWN", true},
                                           {"SKIPPED", false},
                                           {"UNSUPPORTED", false},
                                           {"FAILURE", false},
                                           {"PARTIAL", false},
                                           {"APPLIED", true},
                                           {"APPLIED_OTHER", true}}};

/// new StringTokenizer(s, ","): the tokens between commas, empty ones skipped.
std::vector<std::string> tokens(const std::string& s) {
  std::vector<std::string> out;
  std::string token;
  std::istringstream in(s);
  while (std::getline(in, token, ',')) {
    if (!token.empty()) out.push_back(token);
  }
  return out;
}

void read_relocation(Context& ctx, const Event& e) {
  const std::string* address = e.attribute("ADDRESS");
  if (address == nullptr) {
    ctx.log.append("relocation address not specified.");
    return;
  }
  const auto at = ctx.addresses.parse(address);
  if (!at) throw JavaError("ghidra.program.model.address.AddressFormatException", "Incompatible Relocation Address: " + *address);
  const std::int32_t type = parse_int(e.attribute("TYPE"));
  std::optional<Value::List> values;
  if (const std::string* v = e.attribute("VALUE")) {
    values.emplace();
    for (const std::string& t : tokens(*v)) values->push_back(Value::integer(parse_long(&t)));
  }
  std::optional<Value::Bytes> bytes;
  if (const std::string* b = e.attribute("BYTES")) {
    bytes.emplace();
    for (const std::string& t : tokens(*b)) bytes->push_back(static_cast<std::uint8_t>(parse_int(&t)));
  }
  const std::string* symbol = e.attribute("SYMBOL_NAME");
  const Status* status = &kStatuses[0];
  if (const std::string* given = e.attribute("STATUS")) {
    const std::string upper = to_upper(*given);
    status = nullptr;
    for (const Status& s : kStatuses) {
      if (s.name == upper) status = &s;
    }
    if (status == nullptr) throw sax_exception("Invalid relocation status: " + *given, ctx.parser->line_number(), ctx.parser->column_number());
  }
  if (!bytes && status->has_bytes) {
    ctx.log.append("Relocation at " + *address + " missing required bytes - forced UNKNOWN status.");
    status = &kStatuses[0];
  }
  Value::Object fields{{"address", Value::text(at->item())}, {"status", Value::text(to_lower(status->name))}, {"type", Value::integer(type)},
                       {"length", Value::integer(0)}};
  if (values) fields.emplace_back("values", Value::list(std::move(*values)));
  if (symbol != nullptr) fields.emplace_back("symbol", Value::text(*symbol));
  if (bytes) fields.emplace_back("bytes", Value::bytes(std::move(*bytes)));
  ctx.apply("relocation", std::move(fields));
}

}  // namespace

void read_relocations(Context& ctx) {
  PullParser& parser = *ctx.parser;
  (void)parser.next();
  while (true) {
    const Event* e = parser.next();
    if (e == nullptr) throw JavaError("java.lang.NullPointerException", "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
    if (e->name != "RELOCATION") break;
    try {
      read_relocation(ctx, *e);
    } catch (const JavaError& ex) {
      ctx.log.append_exception(ex);
    }
    // The finally: the RELOCATION's end, always.
    (void)parser.next();
  }
}

}  // namespace geryon::loaders::xml
