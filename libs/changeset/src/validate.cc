#include <algorithm>
#include <charconv>

#include "geryon/changeset/changeset.hh"
#include "geryon/program/program.hh"

namespace geryon::changeset {

namespace {

std::unexpected<Error> missing(std::string_view name) { return fail(Errc::InvalidArgument, "`" + std::string(name) + "` is missing or of the wrong kind"); }

/// Whether the text is an address as written, space or not.
bool address_text(std::string_view text) {
  const std::size_t colon = text.find(':');
  const std::string_view digits = colon == std::string_view::npos ? text : text.substr(colon + 1);
  if (digits.empty() || (colon != std::string_view::npos && colon == 0)) return false;
  std::uint64_t v = 0;
  const auto [end, err] = std::from_chars(digits.data(), digits.data() + digits.size(), v, 16);
  return err == std::errc{} && end == digits.data() + digits.size();
}

Result<void> check(const FieldSpec& spec, const Value& v, const program::Program* program, const std::string& where);

Result<void> check_object(const std::vector<FieldSpec>& members, const Value::Object& object, const program::Program* program, const std::string& where) {
  for (const auto& [name, value] : object) {
    const auto spec = std::ranges::find(members, name, &FieldSpec::name);
    if (spec == members.end()) return fail(Errc::InvalidArgument, where + " doesn't take `" + name + "`");
    if (auto r = check(*spec, value, program, where); !r) return r;
  }
  for (const FieldSpec& spec : members) {
    if (spec.required && find_member(object, spec.name) == nullptr) return fail(Errc::InvalidArgument, where + " needs `" + std::string(spec.name) + "`");
  }
  return {};
}

Result<void> check(const FieldSpec& spec, const Value& v, const program::Program* program, const std::string& where) {
  const auto wrong = [&](std::string_view wanted) {
    return fail(Errc::InvalidArgument, where + ": `" + std::string(spec.name) + "` has to be " + std::string(wanted));
  };
  switch (spec.kind) {
    case FieldKind::Address:
      if (v.as_text() == nullptr || !address_text(*v.as_text())) return wrong("an address");
      if (program != nullptr) {
        if (auto a = parse_address(*program, *v.as_text()); !a) return fail(Errc::InvalidArgument, where + ": " + a.error().message);
      }
      return {};
    case FieldKind::Text:
      return v.as_text() != nullptr ? Result<void>{} : wrong("text");
    case FieldKind::NullableText:
      return v.as_text() != nullptr || v.is_null() ? Result<void>{} : wrong("text or null");
    case FieldKind::Int:
      return v.as_int() || v.as_uint() ? Result<void>{} : wrong("an integer");
    case FieldKind::Bool:
      return v.as_bool() != nullptr ? Result<void>{} : wrong("true or false");
    case FieldKind::Bytes:
      return v.as_bytes() != nullptr ? Result<void>{} : wrong("bytes");
    case FieldKind::Scalar:
      return v.as_int() || v.as_uint() || v.as_text() != nullptr ? Result<void>{} : wrong("an integer or text");
    case FieldKind::Choice: {
      if (v.as_text() == nullptr || std::ranges::find(spec.choices, std::string_view(*v.as_text())) == spec.choices.end()) {
        std::string list;
        for (std::string_view c : spec.choices) list += (list.empty() ? "" : ", ") + std::string(c);
        return wrong("one of " + list);
      }
      return {};
    }
    case FieldKind::Object:
      if (v.as_object() == nullptr) return wrong("an object");
      return check_object(spec.members, *v.as_object(), program, where + " `" + std::string(spec.name) + "`");
    case FieldKind::IntList:
      if (v.as_list() == nullptr) return wrong("a list");
      for (const Value& e : *v.as_list()) {
        if (!e.as_int() && !e.as_uint()) return wrong("a list of integers");
      }
      return {};
    case FieldKind::ItemList:
      if (v.as_list() == nullptr) return wrong("a list");
      for (const Value& e : *v.as_list()) {
        if (e.as_object() == nullptr) return wrong("a list of items");
        const Value* op = find_member(*e.as_object(), "op");
        if (op == nullptr || op->as_text() == nullptr) return wrong("a list of items, each with its `op`");
        const OpSpec* sub = find_op(*op->as_text());
        if (sub == nullptr) return fail(Errc::InvalidArgument, where + " `" + std::string(spec.name) + "`: no op called " + *op->as_text());
        Value::Object fields;
        for (const auto& [name, value] : *e.as_object()) {
          if (name != "op") fields.emplace_back(name, value);
        }
        if (auto r = check_object(sub->fields, fields, program, where + " `" + std::string(spec.name) + "` " + *op->as_text()); !r) return r;
      }
      return {};
    case FieldKind::ObjectList:
      if (v.as_list() == nullptr) return wrong("a list");
      for (const Value& e : *v.as_list()) {
        if (e.as_object() == nullptr) return wrong("a list of objects");
        if (auto r = check_object(spec.members, *e.as_object(), program, where + " `" + std::string(spec.name) + "`"); !r) return r;
      }
      return {};
  }
  return {};
}

Result<void> check_expect(const Item& item) {
  for (const auto& [key, v] : item.expect) {
    const auto where = [&](std::string_view wanted) { return fail(Errc::InvalidArgument, item.op + ": expect `" + key + "` has to be " + std::string(wanted)); };
    if (key == "symbol" || key == "data_type" || key == "comment") {
      if (v.as_text() == nullptr && !v.is_null()) return where("text or null");
      if (key == "comment" && item.get("kind") == nullptr) return where("on an item with a comment `kind`");
    } else if (key == "function") {
      if (v.as_bool() == nullptr) return where("true or false");
    } else if (key == "code_unit") {
      const std::string* s = v.as_text();
      if (s == nullptr || (*s != "instruction" && *s != "data" && *s != "undefined")) return where("instruction, data or undefined");
    } else if (key == "bytes") {
      if (v.as_text() == nullptr || !from_hex(*v.as_text())) return where("hex");
    } else if (key == "signature") {
      if (v.as_text() == nullptr) return where("text");
    } else {
      return fail(Errc::InvalidArgument, item.op + ": nothing to expect called `" + key + "`");
    }
  }
  return {};
}

}  // namespace

std::string_view source_name(Source s) {
  switch (s) {
    case Source::User:
      return "user";
    case Source::Analysis:
      return "analysis";
    case Source::Imported:
      return "imported";
    case Source::Ai:
      return "ai";
  }
  return "user";
}

Result<program::Address> parse_address(const program::Program& program, std::string_view text) {
  const std::size_t colon = text.find(':');
  const program::AddressSpace* space =
      colon == std::string_view::npos ? program.addresses().default_space() : program.addresses().find(std::string(text.substr(0, colon)));
  if (space == nullptr) return fail(Errc::InvalidArgument, "no address space in " + std::string(text));
  const std::string_view digits = colon == std::string_view::npos ? text : text.substr(colon + 1);
  std::uint64_t offset = 0;
  const auto [end, err] = std::from_chars(digits.data(), digits.data() + digits.size(), offset, 16);
  if (digits.empty() || err != std::errc{} || end != digits.data() + digits.size()) return fail(Errc::InvalidArgument, "not an address: " + std::string(text));
  if (offset > space->max_offset()) return fail(Errc::InvalidArgument, "that offset is outside " + space->name);
  return program::Address{space, offset};
}

std::string item_label(const Item& item, std::size_t index) {
  return (item.n ? "item " + std::to_string(*item.n) : "item " + std::to_string(index + 1)) + " (" + item.op + ")";
}

Result<void> validate(const Item& item, const program::Program* program, bool history) {
  const OpSpec* spec = find_op(item.op);
  if (spec == nullptr) return fail(Errc::InvalidArgument, "no op called " + item.op);
  if (spec->history && !history) return fail(Errc::InvalidArgument, item.op + " can't be part of a ChangeSet");
  if (item.confidence && !(*item.confidence >= 0.0 && *item.confidence <= 1.0)) return fail(Errc::InvalidArgument, item.op + ": `confidence` is from 0 to 1");
  if (auto r = check_object(spec->fields, item.fields, program, item.op); !r) return r;
  return check_expect(item);
}

Result<void> validate(const ChangeSet& changes, const program::Program* program, bool history) {
  for (std::size_t i = 0; i < changes.items.size(); ++i) {
    if (auto r = validate(changes.items[i], program, history); !r) return fail(r.error().code, item_label(changes.items[i], i) + ": " + r.error().message);
  }
  return {};
}

Result<std::string> Item::text(std::string_view name) const {
  const Value* v = get(name);
  if (v == nullptr || v->as_text() == nullptr) return missing(name);
  return *v->as_text();
}

Result<std::int64_t> Item::integer(std::string_view name) const {
  const Value* v = get(name);
  if (v == nullptr || !v->as_int()) return missing(name);
  return *v->as_int();
}

Result<std::uint64_t> Item::unsigned_integer(std::string_view name) const {
  const Value* v = get(name);
  if (v == nullptr || !v->as_uint()) return missing(name);
  return *v->as_uint();
}

Result<bool> Item::flag(std::string_view name) const {
  const Value* v = get(name);
  if (v == nullptr || v->as_bool() == nullptr) return missing(name);
  return *v->as_bool();
}

Result<Value::Bytes> Item::bytes(std::string_view name) const {
  const Value* v = get(name);
  if (v == nullptr || v->as_bytes() == nullptr) return missing(name);
  return *v->as_bytes();
}

std::string Item::text_or(std::string_view name, std::string fallback) const {
  const Value* v = get(name);
  return v != nullptr && v->as_text() != nullptr ? *v->as_text() : std::move(fallback);
}

bool Item::flag_or(std::string_view name, bool fallback) const {
  const Value* v = get(name);
  return v != nullptr && v->as_bool() != nullptr ? *v->as_bool() : fallback;
}

}  // namespace geryon::changeset
