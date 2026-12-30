// Ask AI on a type.

#include "geryon/ai/type_action.hh"

#include <algorithm>
#include <charconv>
#include <format>
#include <optional>
#include <set>

#include "action_util.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/type_text.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;
using changeset::Value;
using detail::ai_item;
using detail::confidence_of;
using detail::identifier;
using detail::object_schema;
using detail::text_of;
using detail::type_text;

json nullable(json schema) { return {{"anyOf", json::array({{{"type", "null"}}, std::move(schema)})}}; }

Value text(std::string s) { return Value::text(std::move(s)); }

std::string trimmed(std::string_view s) {
  const auto first = s.find_first_not_of(" \t");
  if (first == std::string_view::npos) return {};
  const auto last = s.find_last_not_of(" \t");
  return std::string(s.substr(first, last - first + 1));
}

/// A number as an answer gives it: an integer, or text in decimal or hex ("0x10", "-4").
std::optional<std::int64_t> number_of(const json& j) {
  if (j.is_number_integer()) return j.get<std::int64_t>();
  if (!j.is_string()) return std::nullopt;
  std::string s = trimmed(j.get<std::string>());
  bool negative = false;
  if (!s.empty() && s.front() == '-') {
    negative = true;
    s.erase(0, 1);
  }
  int base = 10;
  if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    base = 16;
    s.erase(0, 2);
  }
  std::uint64_t v = 0;
  const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
  if (ec != std::errc() || end != s.data() + s.size() || s.empty()) return std::nullopt;
  return negative ? -static_cast<std::int64_t>(v) : static_cast<std::int64_t>(v);
}

std::string declared(const std::string& type, const std::string& name, const std::string& comment) {
  std::string out = type + " " + (name.empty() ? std::string("(unnamed)") : name);
  if (!comment.empty()) out += " // " + comment;
  return out;
}

const char* access_word(edit::TypeAccess::Kind kind) {
  switch (kind) {
    case edit::TypeAccess::Kind::Read: return "reads";
    case edit::TypeAccess::Kind::Write: return "writes";
    case edit::TypeAccess::Kind::Reference: return "takes the address of";
    case edit::TypeAccess::Kind::Compare: return "compares with";
    case edit::TypeAccess::Kind::Assign: return "assigns";
    case edit::TypeAccess::Kind::Case: return "has a case of";
  }
  return "uses";
}

/// The member of a structure's snapshot an offset is in: at its start, or inside it.
const json* member_at(const json& members, std::int64_t offset, bool start_only) {
  for (const json& m : members) {
    const std::int64_t at = m["offset"].get<std::int64_t>(), length = std::max<std::int64_t>(m["length"].get<std::int64_t>(), 1);
    if (start_only ? offset == at : offset >= at && offset < at + length) return &m;
  }
  return nullptr;
}

std::string hex(std::int64_t v) { return v < 0 ? std::format("-{:#x}", -v) : std::format("{:#x}", v); }

/// What an access does, for the prompt.
std::string what_of(const edit::TypeAccess& a, const std::string& type, const json& snapshot) {
  if (snapshot.value("is_enum", false)) {
    std::string named;
    for (const json& v : snapshot["values"]) {
      if (v["value"].get<std::int64_t>() == a.value) named = v["name"].get<std::string>();
    }
    return std::format("{} {}", access_word(a.kind), named.empty() ? std::format("{} ({}, which it hasn't)", a.value, hex(a.value)) : std::format("{} ({})", named, a.value));
  }
  std::string out = access_word(a.kind);
  if (a.kind != edit::TypeAccess::Kind::Reference) out += std::format(" {} byte{}", a.size, a.size == 1 ? "" : "s");
  out += " at offset " + hex(a.offset);
  if (snapshot.value("is_union", false)) {
    for (const json& m : snapshot["members"]) {
      if (m["ordinal"].get<int>() == a.member) out += " (member " + m["name"].get<std::string>() + ")";
    }
  } else if (const json* m = member_at(snapshot["members"], a.offset, false)) {
    const std::string name = (*m)["name"].get<std::string>();
    out += " (member " + (name.empty() ? std::format("at {}, unnamed", hex((*m)["offset"].get<std::int64_t>())) : name) + ")";
  } else {
    out += " (undefined bytes)";
  }
  if (!type.empty()) out += " as " + type;
  if (a.depth > 0) out += std::format(", in a function the pointer is passed to, {} call{} down", a.depth, a.depth == 1 ? "" : "s");
  if (!a.via.empty()) out += " through " + a.via;
  return out;
}

/// The prototype in a decompile's lines: the last line before the body's "{" that isn't blank or
/// a comment.
std::string signature_of(const std::vector<std::string>& c) {
  std::string found;
  for (const std::string& line : c) {
    const std::string t = trimmed(line);
    if (t.starts_with("{")) return found;
    if (!t.empty() && !t.starts_with("/*") && !t.starts_with("//") && !t.starts_with("*")) found = t;
  }
  return {};
}

}  // namespace

const ActionSpec& type_action() {
  static const ActionSpec spec = [] {
    const json& kText = detail::text_schema();
    const json& kConfidence = detail::confidence_schema();
    const json number = {{"anyOf", json::array({{{"type", "integer"}}, {{"type", "string"}}})}};
    const json member = object_schema({{"offset", nullable(number)},
                                       {"ordinal", nullable({{"type", "integer"}})},
                                       {"name", kText},
                                       {"type", nullable(kText)},
                                       {"comment", nullable(kText)},
                                       {"confidence", kConfidence},
                                       {"reason", kText}},
                                      {"name"});
    const json value = object_schema({{"value", number}, {"name", kText}, {"comment", nullable(kText)}, {"confidence", kConfidence}, {"reason", kText}}, {"value", "name"});
    json schema = object_schema({{"name", nullable(kText)},
                                 {"members", {{"type", "array"}, {"items", member}}},
                                 {"values", {{"type", "array"}, {"items", value}}},
                                 {"confidence", kConfidence},
                                 {"reason", kText}},
                                {});
    return ActionSpec{"type", "Type", "type", ActionSpec::Answer::Proposals, false, false, std::move(schema)};
  }();
  return spec;
}

bool default_type_name(std::string_view name) {
  std::string_view s = program::without_conflict(name);
  for (std::string_view base : {"struct", "union", "enum", "astruct", "aunion", "anon_struct", "anon_union", "anon_enum"}) {
    if (!s.starts_with(base)) continue;
    std::string_view rest = s.substr(base.size());
    if (rest.empty()) return true;
    if (rest.front() != '_' || rest.size() < 2) continue;
    rest.remove_prefix(1);
    if (std::ranges::all_of(rest, [](char c) { return c >= '0' && c <= '9'; })) return true;
  }
  return false;
}

json type_context(const TypeSubject& subject, const ContextOptions& options) {
  json out = json::object();
  if (subject.model != nullptr) out["program"] = program_context(*subject.model);
  json type = json::object();
  const program::DataTypeManager* types = subject.types;
  const program::DataTypeRecord* t = types != nullptr ? types->find(subject.id) : nullptr;
  if (t == nullptr) {
    out["type"] = type;
    return out;
  }
  const bool is_enum = t->kind == program::TypeKind::Enum;
  type["kind"] = is_enum ? "enum" : t->is_union ? "union" : "structure";
  type["is_enum"] = is_enum;
  type["is_union"] = t->is_union;
  const std::string type_name = subject.name.empty() ? types->name(t->id) : subject.name;
  type["name"] = type_name;
  type["path"] = subject.path.empty() ? types->path(t->id) : subject.path;
  type["length"] = types->length(t->id);
  type["c"] = program::plain_text(program::type_as_c(*types, t->id));
  json members = json::array(), gaps = json::array(), values = json::array();
  if (is_enum && subject.values) {
    // As the editor has it: its C written here.
    std::string c = "enum " + type_name + " {\n";
    for (const TypeSubject::EnumValue& v : *subject.values) {
      values.push_back({{"name", v.name}, {"value", v.value}, {"comment", v.comment}});
      c += "    " + v.name + " = " + hex(v.value) + "," + (v.comment.empty() ? std::string() : " // " + v.comment) + "\n";
    }
    type["c"] = c + "};";
  } else if (is_enum) {
    for (std::size_t i = 0; i < t->values.size(); ++i) {
      const auto& [name, value] = t->values[i];
      values.push_back({{"name", name}, {"value", value}, {"comment", i < t->value_comments.size() ? t->value_comments[i].value_or("") : std::string()}});
    }
  } else {
    std::vector<program::TypeComponent> parts = t->components;
    std::ranges::sort(parts, {}, &program::TypeComponent::ordinal);
    for (const program::TypeComponent& c : parts) {
      if (c.type == 0) continue;
      members.push_back({{"ordinal", c.ordinal}, {"offset", c.offset}, {"length", c.length}, {"name", c.name.value_or("")},
                         {"type", types->display_name(c.type)}, {"comment", c.comment.value_or("")}});
    }
    // A structure that isn't packed: its undefined bytes, where a field can go.
    if (!t->is_union && t->packing < 0) {
      const int length = types->length(t->id);
      std::vector<bool> taken(static_cast<std::size_t>(std::max(length, 0)), false);
      for (const json& m : members) {
        const std::int64_t at = m["offset"].get<std::int64_t>(), n = std::max<std::int64_t>(m["length"].get<std::int64_t>(), 1);
        for (std::int64_t b = at; b < at + n && b < length; ++b) {
          if (b >= 0) taken[static_cast<std::size_t>(b)] = true;
        }
      }
      for (int b = 0; b < length;) {
        if (taken[static_cast<std::size_t>(b)]) {
          ++b;
          continue;
        }
        int e = b;
        while (e < length && !taken[static_cast<std::size_t>(e)]) ++e;
        gaps.push_back({{"offset", b}, {"length", e - b}});
        b = e;
      }
    }
  }
  type["members"] = std::move(members);
  type["gaps"] = std::move(gaps);
  type["values"] = std::move(values);

  // The functions, in the order their accesses come.
  std::vector<program::Address> order;
  std::map<program::Address, std::vector<std::size_t>> by_function;
  for (std::size_t i = 0; i < subject.accesses.size(); ++i) {
    const program::Address f = subject.accesses[i].function;
    if (!by_function.contains(f)) order.push_back(f);
    by_function[f].push_back(i);
  }
  json functions = json::array();
  const int k = std::max(0, options.type_lines_around);
  std::size_t left_out = 0;
  for (const program::Address entry : order) {
    if (static_cast<int>(functions.size()) >= std::max(0, options.type_functions)) {
      ++left_out;
      continue;
    }
    json f;
    const auto named = subject.names.find(entry);
    f["name"] = named != subject.names.end() ? named->second : entry.str();
    f["entry"] = entry.str();
    const auto c = subject.code.find(entry);
    const std::vector<std::string>* lines = c != subject.code.end() ? &c->second : nullptr;
    f["signature"] = lines != nullptr ? signature_of(*lines) : std::string();
    std::set<int> shown;
    std::map<int, std::string> own;  // an access's own line, where there's no C kept
    json accesses = json::array();
    std::set<std::pair<int, std::string>> said;
    for (const std::size_t i : by_function[entry]) {
      const edit::TypeAccess& a = subject.accesses[i];
      const std::string what = what_of(a, i < subject.access_types.size() ? subject.access_types[i] : std::string(), type);
      if (!said.insert({a.line, what}).second) continue;
      accesses.push_back({{"line", a.line >= 0 ? json(a.line + 1) : json()}, {"what", what}});
      if (a.line < 0) continue;
      if (lines == nullptr) {
        own[a.line] = a.text;
        shown.insert(a.line);
        continue;
      }
      for (int l = std::max(0, a.line - k); l <= std::min(static_cast<int>(lines->size()) - 1, a.line + k); ++l) shown.insert(l);
    }
    std::string code;
    int previous = -1;
    for (const int l : shown) {
      if (previous >= 0 && l > previous + 1) code += "  ...\n";
      code += std::format("{:>5}: {}\n", l + 1, lines != nullptr ? (*lines)[static_cast<std::size_t>(l)] : own[l]);
      previous = l;
    }
    if (!code.empty()) code.pop_back();
    f["code"] = std::move(code);
    f["accesses"] = std::move(accesses);
    functions.push_back(std::move(f));
  }
  out["type"] = std::move(type);
  out["functions"] = std::move(functions);
  json unseen = json::array();
  for (const std::int64_t v : subject.unseen_values) unseen.push_back(std::format("{} ({})", v, hex(v)));
  out["unseen_values"] = std::move(unseen);
  out["truncated"] = json::array();
  if (left_out > 0) out["truncated"].push_back(std::format("the accesses in {} more function{} (ai.context.type_functions)", left_out, left_out == 1 ? "" : "s"));
  return out;
}

Result<json> fit_type_context(json context, int budget, const std::function<Result<int>(const json&)>& measure) {
  auto n = measure(context);
  if (!n) return std::unexpected(n.error());
  if (*n <= budget) return context;
  json& functions = context["functions"];
  std::size_t dropped = 0;
  while (functions.is_array() && !functions.empty()) {
    functions.erase(functions.size() - 1);
    ++dropped;
    n = measure(context);
    if (!n) return std::unexpected(n.error());
    if (*n <= budget) break;
  }
  if (*n > budget) return fail(Errc::InvalidArgument, "the type's context doesn't fit the prompt's budget of " + std::to_string(budget) + " tokens, even without its code");
  if (!context["truncated"].is_array()) context["truncated"] = json::array();
  context["truncated"].push_back(std::format("the accesses in {} more function{} to fit the budget", dropped, dropped == 1 ? "" : "s"));
  return context;
}

ReadAnswer read_type_answer(const json& answer, const json& type) {
  ReadAnswer out;
  if (!answer.is_object() || !type.is_object() || !type.contains("path")) return out;
  const std::string path = type["path"].get<std::string>(), name = type["name"].get<std::string>();
  const bool is_enum = type.value("is_enum", false), is_union = type.value("is_union", false);
  const auto finish = [&](Proposal& p, const json& from) {
    p.confidence = confidence_of(from);
    p.reason = text_of(from, "reason");
    out.proposals.push_back(std::move(p));
  };
  // The type's own name last, so that the others name it by the path it has now.
  struct {
    std::optional<Proposal> rename;
  } last;

  // The type's own name.
  if (const std::string renamed = text_of(answer, "name"); !renamed.empty() && renamed != name) {
    if (!identifier(renamed)) {
      out.dropped.push_back(std::format("the name \"{}\" isn't a C identifier", renamed));
    } else {
      Proposal p;
      p.item = ai_item("type_rename", {{"type", text(path)}, {"name", text(renamed)}}, answer);
      p.kind = "Rename type";
      p.where = path;
      p.now = name;
      p.proposed = renamed;
      if (!default_type_name(name)) {
        p.checked = false;
        p.warning = "replaces the type's name";
      }
      p.confidence = confidence_of(answer);
      p.reason = text_of(answer, "reason");
      last.rename = std::move(p);
    }
  }

  const auto read = [&] {
    if (is_enum) {
      const auto values = answer.find("values");
      if (values == answer.end() || !values->is_array()) return;
      std::set<std::int64_t> seen;
      for (const json& v : *values) {
        if (!v.is_object()) continue;
        const auto value = v.contains("value") ? number_of(v["value"]) : std::nullopt;
        const std::string value_name = text_of(v, "name"), comment = text_of(v, "comment");
        if (!value) {
          out.dropped.push_back(std::format("the value named \"{}\" has no number", value_name));
          continue;
        }
        if (!identifier(value_name)) {
          out.dropped.push_back(std::format("the name \"{}\" for {} isn't a C identifier", value_name, *value));
          continue;
        }
        if (!seen.insert(*value).second) {
          out.dropped.push_back(std::format("{} was proposed twice", *value));
          continue;
        }
        const json* existing = nullptr;
        const json* named = nullptr;
        for (const json& e : type["values"]) {
          if (e["value"].get<std::int64_t>() == *value && existing == nullptr) existing = &e;
          if (e["name"].get<std::string>() == value_name) named = &e;
        }
        if (named != nullptr && named != existing) {
          out.dropped.push_back(std::format("{} is already the name of {}", value_name, (*named)["value"].get<std::int64_t>()));
          continue;
        }
        Proposal p;
        p.where = std::format("{} = {}", name, *value);
        Value::Object fields{{"type", text(path)}, {"name", text(value_name)}, {"value", Value::integer(*value)}};
        if (existing == nullptr) {
          if (!comment.empty()) fields.emplace_back("comment", text(comment));
          p.item = ai_item("type_enum_add", std::move(fields), v);
          p.kind = "New value";
          p.proposed = declared("", value_name, comment).substr(1);
          finish(p, v);
          continue;
        }
        const std::string old_name = (*existing)["name"].get<std::string>(), old_comment = (*existing)["comment"].get<std::string>();
        const std::string new_comment = comment.empty() ? old_comment : comment;
        if (old_name == value_name && old_comment == new_comment) continue;
        if (!new_comment.empty()) fields.emplace_back("comment", text(new_comment));
        p.before.push_back(ai_item("type_enum_remove", {{"type", text(path)}, {"name", text(old_name)}}, v));
        p.item = ai_item("type_enum_add", std::move(fields), v);
        p.kind = old_name != value_name ? "Rename value" : "Value comment";
        p.now = declared("", old_name, old_comment).substr(1);
        p.proposed = declared("", value_name, new_comment).substr(1);
        if (old_name != value_name) {
          p.checked = false;
          p.warning = "replaces a value's name";
        }
        finish(p, v);
      }
      return;
    }

    const auto members = answer.find("members");
    if (members == answer.end() || !members->is_array()) return;
    // Names and comments first, by the ordinals the type has now; then what changes its layout,
    // by offset (a union's in place), so that the items apply in their order.
    std::vector<Proposal> layout;
    std::set<std::int64_t> seen;
    for (const json& m : *members) {
      if (!m.is_object()) continue;
      const std::string field = text_of(m, "name"), new_type = trimmed(text_of(m, "type")), comment = text_of(m, "comment");
      if (!field.empty() && !identifier(field)) {
        out.dropped.push_back(std::format("the name \"{}\" isn't a C identifier", field));
        continue;
      }
      if (!new_type.empty() && !type_text(new_type)) {
        out.dropped.push_back(std::format("\"{}\" isn't a type", new_type));
        continue;
      }
      // Which member: a union's by ordinal, a structure's by offset.
      const json* member = nullptr;
      std::int64_t offset = 0;
      if (is_union) {
        const auto ordinal = m.contains("ordinal") ? number_of(m["ordinal"]) : std::nullopt;
        if (!ordinal) {
          out.dropped.push_back(std::format("the member \"{}\" has no ordinal", field));
          continue;
        }
        for (const json& e : type["members"]) {
          if (e["ordinal"].get<std::int64_t>() == *ordinal) member = &e;
        }
        if (member == nullptr) {
          out.dropped.push_back(std::format("the union has no member {}", *ordinal));
          continue;
        }
        offset = *ordinal;
      } else {
        const auto at = m.contains("offset") ? number_of(m["offset"]) : std::nullopt;
        if (!at) {
          out.dropped.push_back(std::format("the member \"{}\" has no offset", field));
          continue;
        }
        offset = *at;
        member = member_at(type["members"], offset, true);
        if (member == nullptr) {
          if (const json* inside = member_at(type["members"], offset, false)) {
            const std::string inside_name = (*inside)["name"].get<std::string>();
            out.dropped.push_back(std::format("{} is inside the member {}", hex(offset), inside_name.empty() ? hex((*inside)["offset"].get<std::int64_t>()) : inside_name));
            continue;
          }
          const bool in_gap = std::ranges::any_of(type["gaps"], [&](const json& g) {
            const std::int64_t start = g["offset"].get<std::int64_t>();
            return offset >= start && offset < start + g["length"].get<std::int64_t>();
          });
          if (!in_gap) {
            out.dropped.push_back(std::format("{} is past the end of {}", hex(offset), name));
            continue;
          }
        }
      }
      if (!seen.insert(offset).second) {
        out.dropped.push_back(std::format("the member at {} was proposed twice", is_union ? std::to_string(offset) : hex(offset)));
        continue;
      }
      Proposal p;
      if (member == nullptr) {
        // A new field in the undefined bytes.
        if (new_type.empty() || field.empty()) {
          out.dropped.push_back(std::format("a new field at {} needs a name and a type", hex(offset)));
          continue;
        }
        Value::Object fields{{"type", text(path)}, {"offset", Value::integer(offset)}, {"member", text(new_type)}, {"name", text(field)}};
        if (!comment.empty()) fields.emplace_back("comment", text(comment));
        p.item = ai_item("type_member_replace", std::move(fields), m);
        p.kind = "New field";
        p.where = std::format("{} at {}", name, hex(offset));
        p.now = "undefined";
        p.proposed = declared(new_type, field, comment);
        p.confidence = confidence_of(m);
        p.reason = text_of(m, "reason");
        layout.push_back(std::move(p));
        continue;
      }
      const std::string old_name = (*member)["name"].get<std::string>(), old_type = (*member)["type"].get<std::string>(),
                        old_comment = (*member)["comment"].get<std::string>();
      const std::string next_name = field.empty() ? old_name : field, next_type = new_type.empty() ? old_type : new_type,
                        next_comment = comment.empty() ? old_comment : comment;
      if (next_name == old_name && next_type == old_type && next_comment == old_comment) continue;
      const int ordinal = (*member)["ordinal"].get<int>();
      if (next_type != old_type) {
        // A structure's member replaced at its offset; a union's taken out and put back in its
        // place (a union has no replace).
        Value::Object fields{{"type", text(path)}};
        if (is_union) {
          fields.emplace_back("ordinal", Value::integer(ordinal));
        } else {
          fields.emplace_back("offset", Value::integer(offset));
        }
        fields.emplace_back("member", text(next_type));
        if (!next_name.empty()) fields.emplace_back("name", text(next_name));
        if (!next_comment.empty()) fields.emplace_back("comment", text(next_comment));
        if (is_union) {
          p.before.push_back(ai_item("type_member_delete", {{"type", text(path)}, {"ordinals", Value::list({Value::integer(ordinal)})}}, m));
          p.item = ai_item("type_member_insert", std::move(fields), m);
        } else {
          p.item = ai_item("type_member_replace", std::move(fields), m);
        }
        p.kind = "Retype member";
      } else {
        Value::Object fields{{"type", text(path)}, {"ordinal", Value::integer(ordinal)}};
        if (next_name != old_name) fields.emplace_back("name", text(next_name));
        if (next_comment != old_comment) fields.emplace_back("comment", text(next_comment));
        p.item = ai_item("type_member_edit", std::move(fields), m);
        p.kind = next_name != old_name ? "Rename member" : "Member comment";
      }
      p.where = std::format("{}.{}", name, old_name.empty() ? (is_union ? std::format("member {}", ordinal) : std::format("field_{:#x}", offset)) : old_name);
      p.now = declared(old_type, old_name, old_comment);
      p.proposed = declared(next_type, next_name, next_comment);
      if (!is_union) p.member_offset = offset;
      if (!old_name.empty() && next_name != old_name) {
        p.checked = false;
        p.warning = "replaces a member's name";
      }
      if (next_type != old_type) {
        p.confidence = confidence_of(m);
        p.reason = text_of(m, "reason");
        layout.push_back(std::move(p));
      } else {
        finish(p, m);
      }
    }
    for (Proposal& p : layout) out.proposals.push_back(std::move(p));
  };
  read();
  if (last.rename) out.proposals.push_back(std::move(*last.rename));
  return out;
}

}  // namespace geryon::ai
