// The JSON form: what people, scripts, AI and MCP read and write.

#include <algorithm>

#include <nlohmann/json.hpp>

#include "geryon/changeset/changeset.hh"

namespace geryon::changeset {

namespace {

using json = nlohmann::ordered_json;

Value from_json_value(const json& j) {
  switch (j.type()) {
    case json::value_t::null:
    case json::value_t::discarded:
      return {};
    case json::value_t::boolean:
      return Value::boolean(j.get<bool>());
    case json::value_t::number_integer:
      return Value::integer(j.get<std::int64_t>());
    case json::value_t::number_unsigned:
      return Value::unsigned_integer(j.get<std::uint64_t>());
    case json::value_t::number_float:
      return Value::real(j.get<double>());
    case json::value_t::string:
      return Value::text(j.get<std::string>());
    case json::value_t::binary: {
      const auto& b = j.get_binary();
      return Value::bytes(Value::Bytes(b.begin(), b.end()));
    }
    case json::value_t::array: {
      Value::List out;
      out.reserve(j.size());
      for (const json& e : j) out.push_back(from_json_value(e));
      return Value::list(std::move(out));
    }
    case json::value_t::object: {
      Value::Object out;
      out.reserve(j.size());
      for (const auto& [k, v] : j.items()) out.emplace_back(k, from_json_value(v));
      return Value::object(std::move(out));
    }
  }
  return {};
}

json to_json_value(const Value& v) {
  switch (v.kind()) {
    case Value::Kind::Null:
      return nullptr;
    case Value::Kind::Bool:
      return *v.as_bool();
    case Value::Kind::Int:
      return *v.as_int();
    case Value::Kind::UInt:
      return *v.as_uint();
    case Value::Kind::Real:
      return *v.as_real();
    case Value::Kind::Text:
      return *v.as_text();
    case Value::Kind::Bytes:
      return to_hex(*v.as_bytes());
    case Value::Kind::List: {
      json out = json::array();
      for (const Value& e : *v.as_list()) out.push_back(to_json_value(e));
      return out;
    }
    case Value::Kind::Object: {
      json out = json::object();
      for (const auto& [k, e] : *v.as_object()) out[k] = to_json_value(e);
      return out;
    }
  }
  return nullptr;
}

/// Hex text where the op table wants bytes.
Result<void> normalize(Item& item) {
  const OpSpec* spec = find_op(item.op);
  if (spec == nullptr) return {};
  for (auto& [name, value] : item.fields) {
    const auto field = std::ranges::find(spec->fields, name, &FieldSpec::name);
    if (field == spec->fields.end() || field->kind != FieldKind::Bytes || value.as_text() == nullptr) continue;
    auto bytes = from_hex(*value.as_text());
    if (!bytes) return fail(Errc::Parse, item.op + ": `" + name + "` isn't hex");
    value = Value::bytes(std::move(*bytes));
  }
  return {};
}

Result<Item> item_from(const json& j) {
  if (!j.is_object()) return fail(Errc::Parse, "an item has to be an object");
  const auto op = j.find("op");
  if (op == j.end() || !op->is_string()) return fail(Errc::Parse, "an item needs an `op`");
  Item item;
  item.op = op->get<std::string>();
  for (const auto& [key, value] : j.items()) {
    if (key == "op") continue;
    if (key == "n") {
      if (!value.is_number_integer()) return fail(Errc::Parse, "`n` has to be an integer");
      item.n = value.get<std::int64_t>();
    } else if (key == "source") {
      const std::string s = value.is_string() ? value.get<std::string>() : std::string();
      if (s == "user") {
        item.source = Source::User;
      } else if (s == "analysis") {
        item.source = Source::Analysis;
      } else if (s == "imported") {
        item.source = Source::Imported;
      } else if (s == "ai") {
        item.source = Source::Ai;
      } else {
        return fail(Errc::Parse, "`source` is user, analysis, imported or ai");
      }
    } else if (key == "expect") {
      if (!value.is_object()) return fail(Errc::Parse, "`expect` has to be an object");
      item.expect = *from_json_value(value).as_object();
    } else if (key == "rationale") {
      if (!value.is_string()) return fail(Errc::Parse, "`rationale` has to be text");
      item.rationale = value.get<std::string>();
    } else if (key == "confidence") {
      if (!value.is_number()) return fail(Errc::Parse, "`confidence` has to be a number");
      item.confidence = value.get<double>();
    } else {
      item.fields.emplace_back(key, from_json_value(value));
    }
  }
  if (auto r = normalize(item); !r) return std::unexpected(r.error());
  return item;
}

json item_json(const Item& item) {
  json out = json::object();
  out["op"] = item.op;
  if (item.n) out["n"] = *item.n;
  for (const auto& [k, v] : item.fields) out[k] = to_json_value(v);
  if (item.source != Source::User) out["source"] = std::string(source_name(item.source));
  if (!item.expect.empty()) out["expect"] = to_json_value(Value::object(item.expect));
  if (!item.rationale.empty()) out["rationale"] = item.rationale;
  if (item.confidence) out["confidence"] = *item.confidence;
  return out;
}

Result<json> parse(std::string_view text) {
  try {
    return json::parse(text.begin(), text.end());
  } catch (const json::exception& e) {
    return fail(Errc::Parse, e.what());
  }
}

}  // namespace

Result<Item> item_from_json(std::string_view text) {
  auto j = parse(text);
  if (!j) return std::unexpected(j.error());
  return item_from(*j);
}

Result<ChangeSet> from_json(std::string_view text) {
  ChangeSet out;
  const std::size_t start = text.find_first_not_of(" \t\r\n");
  if (start == std::string_view::npos) return out;
  // A document is one object with items; anything else is a line an item.
  const std::size_t first_end = text.find('\n', start);
  const std::string_view first_line = text.substr(start, first_end == std::string_view::npos ? std::string_view::npos : first_end - start);
  const auto line = parse(first_line);
  const bool lines = line && line->is_object() && line->contains("op");
  if (!lines) {
    auto doc = parse(text);
    if (!doc) return std::unexpected(doc.error());
    if (!doc->is_object() || !doc->contains("items")) return fail(Errc::Parse, "a ChangeSet is an object with `items`, or one item a line");
    if (const auto version = doc->find("changeset"); version != doc->end() && (!version->is_number_integer() || version->get<int>() != 1)) {
      return fail(Errc::Unsupported, "this is a newer ChangeSet than this Geryon reads");
    }
    // value("label", "") throws where the key holds anything but text: a hostile document's said
    // as a parse error, as an item's fields are.
    for (const auto& [key, into] : {std::pair<const char*, std::string*>{"label", &out.label}, {"origin", &out.origin}}) {
      const auto it = doc->find(key);
      if (it == doc->end() || it->is_null()) continue;
      if (!it->is_string()) return fail(Errc::Parse, std::string("`") + key + "` has to be text");
      *into = it->get<std::string>();
    }
    const json& items = doc->at("items");
    if (!items.is_array()) return fail(Errc::Parse, "`items` has to be a list");
    out.items.reserve(items.size());
    for (std::size_t i = 0; i < items.size(); ++i) {
      auto item = item_from(items[i]);
      if (!item) return fail(item.error().code, "item " + std::to_string(i + 1) + ": " + item.error().message);
      out.items.push_back(std::move(*item));
    }
    return out;
  }
  std::size_t at = start, number = 0;
  while (at < text.size()) {
    std::size_t end = text.find('\n', at);
    if (end == std::string_view::npos) end = text.size();
    const std::string_view one = text.substr(at, end - at);
    ++number;
    if (one.find_first_not_of(" \t\r") != std::string_view::npos) {
      auto item = item_from_json(one);
      if (!item) return fail(item.error().code, "line " + std::to_string(number) + ": " + item.error().message);
      out.items.push_back(std::move(*item));
    }
    at = end + 1;
  }
  return out;
}

std::string item_to_json(const Item& item) { return item_json(item).dump(-1, ' ', false, json::error_handler_t::replace); }

std::string to_json_lines(const ChangeSet& changes) {
  std::string out;
  for (const Item& item : changes.items) out += item_to_json(item) + "\n";
  return out;
}

std::string to_json(const ChangeSet& changes, bool pretty) {
  json doc = json::object();
  doc["changeset"] = 1;
  if (!changes.label.empty()) doc["label"] = changes.label;
  if (!changes.origin.empty()) doc["origin"] = changes.origin;
  json items = json::array();
  for (const Item& item : changes.items) items.push_back(item_json(item));
  doc["items"] = std::move(items);
  // A name from a binary needn't be UTF-8; JSON can only say so with a replacement character.
  return doc.dump(pretty ? 2 : -1, ' ', false, json::error_handler_t::replace) + "\n";
}

}  // namespace geryon::changeset
