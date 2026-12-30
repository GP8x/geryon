// The pretty printer and diff: what a review shows, and `geryon-cli changeset show`.

#include "geryon/changeset/describe.hh"

#include <format>
#include <map>

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::changeset {

namespace {

/// Short and quoted where it's text: a long comment or signature is cut.
std::string shown(const Value& v) {
  switch (v.kind()) {
    case Value::Kind::Null:
      return "none";
    case Value::Kind::Bool:
      return *v.as_bool() ? "true" : "false";
    case Value::Kind::Int:
      return std::to_string(*v.as_int());
    case Value::Kind::UInt:
      return std::to_string(*v.as_uint());
    case Value::Kind::Real:
      return std::to_string(*v.as_real());
    case Value::Kind::Text: {
      std::string s = *v.as_text();
      for (char& c : s) {
        if (c == '\n') c = ' ';
      }
      if (s.size() > 60) s = s.substr(0, 57) + "...";
      return "\"" + s + "\"";
    }
    case Value::Kind::Bytes: {
      const Value::Bytes& b = *v.as_bytes();
      std::string hex = to_hex(b.size() > 16 ? Value::Bytes(b.begin(), b.begin() + 16) : b);
      return hex + (b.size() > 16 ? "... (" + std::to_string(b.size()) + " bytes)" : "");
    }
    case Value::Kind::List:
      return "[" + std::to_string(v.as_list()->size()) + "]";
    case Value::Kind::Object: {
      std::string out;
      for (const auto& [k, e] : *v.as_object()) {
        if (e.as_bool() != nullptr && !*e.as_bool()) continue;
        out += (out.empty() ? "" : " ") + k + (e.as_bool() != nullptr ? "" : "=" + shown(e));
      }
      return "{" + out + "}";
    }
  }
  return {};
}

std::string quoted(const std::optional<std::string>& s) { return s ? shown(Value::text(*s)) : "none"; }

/// The field an item is about, besides its address: what tells two of the same op apart.
const Value* key_field(const Item& item) {
  for (std::string_view key : {"name", "kind", "map", "tag", "flag", "callsite", "to", "op_index", "offset", "ordinal", "pick", "type", "category"}) {
    if (const Value* v = item.get(key)) return v;
  }
  return nullptr;
}

const Value* subject(const Item& item) {
  for (std::string_view key : {"address", "entry", "from"}) {
    if (const Value* v = item.get(key)) return v;
  }
  return nullptr;
}

std::string key_of(const Item& item) {
  std::string key = item.op;
  if (const Value* s = subject(item)) key += " " + shown(*s);
  if (const Value* k = key_field(item)) key += " " + shown(*k);
  return key;
}

}  // namespace

std::string describe(const Item& item, const program::Program* program, const listing::ListingModel* model) {
  std::string line = item.op;
  const Value* where = subject(item);
  if (where != nullptr && where->as_text() != nullptr) line += " " + *where->as_text();
  // What's there now, for the ops a reader most wants it for.
  std::optional<program::Address> at;
  if (program != nullptr && where != nullptr && where->as_text() != nullptr) {
    if (auto a = parse_address(*program, *where->as_text())) at = *a;
  }
  const bool live = model != nullptr && at.has_value();
  if (item.op == "rename" || item.op == "variable_rename" || item.op == "equate_rename") {
    line += " " + shown(item.get("name") != nullptr ? *item.get("name") : Value{}) + " -> " + shown(item.get("new_name") != nullptr ? *item.get("new_name") : Value{});
  } else if (item.op == "comment") {
    const std::string kind = item.text_or("kind", "EOL");
    const int number = kind == "PRE" ? 1 : kind == "POST" ? 2 : kind == "PLATE" ? 3 : kind == "REPEATABLE" ? 4 : 0;  // CommentType
    line += " " + kind;
    if (live) line += " " + quoted(model->comment_at(*at, number)) + " ->";
    line += " " + shown(item.get("text") != nullptr ? *item.get("text") : Value{});
  } else if ((item.op == "write_bytes" || item.op == "patch") && item.get("hex") != nullptr) {
    const Value& hex = *item.get("hex");
    if (live && hex.as_bytes() != nullptr) line += " " + to_hex(model->bytes(*at, static_cast<int>(hex.as_bytes()->size()))) + " ->";
    line += " " + shown(hex);
    if (const Value* note = item.get("note"); item.op == "patch" && note != nullptr) line += " note=" + shown(*note);
  } else if (item.op == "signature" && item.get("text") != nullptr) {
    if (live) {
      if (const program::Function* f = model->function_at(*at)) line += " " + shown(Value::text(model->signature(*f))) + " ->";
    }
    line += " " + shown(*item.get("text"));
  } else {
    for (const auto& [k, v] : item.fields) {
      if (&v == where) continue;
      if (k == "decompiled" && v.as_bytes() != nullptr) {
        line += " decompiled=<" + std::to_string(v.as_bytes()->size()) + " bytes>";  // the decompiler's own output
        continue;
      }
      line += " " + k + "=" + shown(v);
    }
    if (live && (item.op == "create_label" || item.op == "function_create_at" || item.op == "function_create")) {
      if (const program::Symbol* s = model->primary_symbol(*at)) line += " (now " + shown(Value::text(model->symbols().name(*s))) + ")";
    }
  }
  if (item.source != Source::User) line += " [" + std::string(source_name(item.source)) + "]";
  if (item.confidence) {
    // A set that wasn't validated may say anything: what isn't from 0 to 1 is shown as it is.
    const double confidence = *item.confidence;
    line += confidence >= 0 && confidence <= 1 ? " (" + std::to_string(static_cast<int>(confidence * 100 + 0.5)) + "%)"
                                               : std::format(" (confidence {:g})", confidence);
  }
  if (!item.expect.empty()) line += " if " + shown(Value::object(item.expect));
  if (!item.rationale.empty()) line += " -- " + item.rationale;
  return line;
}

std::string describe(const ChangeSet& changes, const program::Program* program, const listing::ListingModel* model) {
  std::string out;
  if (!changes.label.empty()) out += changes.label + "\n";
  if (!changes.origin.empty()) out += "from " + changes.origin + "\n";
  for (std::size_t i = 0; i < changes.items.size(); ++i) {
    const Item& item = changes.items[i];
    out += std::to_string(item.n.value_or(static_cast<std::int64_t>(i + 1))) + "  " + describe(item, program, model) + "\n";
  }
  return out;
}

std::vector<Difference> diff(const ChangeSet& before, const ChangeSet& after) {
  // Items with the same key are matched in order: the first with the first.
  std::map<std::string, std::vector<std::size_t>> waiting;
  for (std::size_t i = 0; i < before.items.size(); ++i) waiting[key_of(before.items[i])].push_back(i);
  std::map<std::string, std::size_t> used;
  std::vector<bool> matched(before.items.size(), false);
  std::vector<Difference> out;
  for (std::size_t j = 0; j < after.items.size(); ++j) {
    const std::string key = key_of(after.items[j]);
    auto& list = waiting[key];
    std::size_t& next = used[key];
    if (next >= list.size()) {
      out.push_back({Difference::Kind::Added, 0, j});
      continue;
    }
    const std::size_t i = list[next++];
    matched[i] = true;
    if (!(before.items[i] == after.items[j])) out.push_back({Difference::Kind::Changed, i, j});
  }
  for (std::size_t i = 0; i < before.items.size(); ++i) {
    if (!matched[i]) out.push_back({Difference::Kind::Removed, i, 0});
  }
  return out;
}

std::string describe_diff(const ChangeSet& before, const ChangeSet& after) {
  std::string out;
  for (const Difference& d : diff(before, after)) {
    switch (d.kind) {
      case Difference::Kind::Added:
        out += "+ " + describe(after.items[d.after]) + "\n";
        break;
      case Difference::Kind::Removed:
        out += "- " + describe(before.items[d.before]) + "\n";
        break;
      case Difference::Kind::Changed:
        out += "~ " + describe(before.items[d.before]) + "\n  " + describe(after.items[d.after]) + "\n";
        break;
    }
  }
  return out;
}

}  // namespace geryon::changeset
