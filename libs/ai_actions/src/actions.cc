#include "geryon/ai/actions.hh"
#include "geryon/ai/triage.hh"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <format>
#include <mutex>
#include <set>
#include <utility>

#include "action_util.hh"
#include "geryon/ai/graph_ai.hh"
#include "geryon/ai/prompts.hh"
#include "geryon/ai/type_action.hh"
#include "geryon/base/json_field.hh"
#include "geryon/decomp/high.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/provenance.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;
using changeset::Item;
using changeset::Value;

using detail::ai_item;
using detail::confidence_of;
using detail::identifier;
using detail::object_schema;
using detail::text_of;
using detail::type_text;
const json& kConfidence = detail::confidence_schema();
const json& kText = detail::text_schema();

std::vector<ActionSpec> make_actions() {
  using A = ActionSpec::Answer;
  const json name_schema = object_schema(
      {{"function", {{"anyOf", json::array({{{"type", "null"}}, object_schema({{"name", kText}, {"confidence", kConfidence}, {"reason", kText}}, {"name"})})}}},
       {"variables", {{"type", "array"}, {"items", object_schema({{"old", kText}, {"new", kText}, {"confidence", kConfidence}, {"reason", kText}}, {"old", "new"})}}}},
      {"variables"});
  const json retype_schema = object_schema(
      {{"return_type", {{"anyOf", json::array({{{"type", "null"}}, object_schema({{"type", kText}, {"confidence", kConfidence}, {"reason", kText}}, {"type"})})}}},
       {"variables", {{"type", "array"}, {"items", object_schema({{"name", kText}, {"type", kText}, {"confidence", kConfidence}, {"reason", kText}}, {"name", "type"})}}}},
      {"variables"});
  const json comment_schema = object_schema(
      {{"comments",
        {{"type", "array"},
         {"items", object_schema({{"address", kText}, {"kind", {{"type", "string"}, {"enum", {"eol", "pre"}}}}, {"text", kText}, {"confidence", kConfidence}, {"reason", kText}},
                                 {"address", "kind", "text"})}}}},
      {"comments"});
  const json struct_schema = object_schema(
      {{"name", kText},
       {"size", {{"anyOf", json::array({{{"type", "null"}}, {{"type", "integer"}}})}}},
       {"fields", {{"type", "array"}, {"items", object_schema({{"offset", {{"type", "integer"}}}, {"name", kText}, {"type", kText}, {"comment", kText}}, {"offset", "name", "type"})}}},
       {"confidence", kConfidence},
       {"reason", kText}},
      {"name", "fields"});
  const json tags_schema = object_schema(
      {{"tags", {{"type", "array"}, {"items", object_schema({{"tag", kText}, {"confidence", kConfidence}, {"reason", kText}}, {"tag"})}}}}, {"tags"});
  return {
      {"explain", "Explain", "explain", A::Text, false, false, nullptr},
      {"summarize", "Summarize", "summarize", A::Text, false, false, nullptr},
      {"name", "Name", "name", A::Proposals, false, false, name_schema},
      {"retype", "Retype", "retype", A::Proposals, false, false, retype_schema},
      {"comment", "Comment", "comment", A::Proposals, true, false, comment_schema},
      {"struct", "Structure", "struct", A::Proposals, false, true, struct_schema},
      {"vulnerabilities", "Vulnerabilities", "vulnerabilities", A::Text, true, false, nullptr},
      {"tags", "Suggest Tags", "tags", A::Proposals, false, false, tags_schema},
  };
}

/// What's there now, as the overwrite matrix knows it; none for something default.
std::optional<edit::ItemState> state_of(program::Provenance p) {
  switch (p) {
    case program::Provenance::Default:
      return std::nullopt;
    case program::Provenance::Analysis:
      return edit::ItemState::Analysis;
    case program::Provenance::Imported:
      return edit::ItemState::Imported;
    case program::Provenance::AiUnreviewed:
      return edit::ItemState::AiUnreviewed;
    case program::Provenance::AiReviewed:
      return edit::ItemState::AiReviewed;
    case program::Provenance::Human:
    case program::Provenance::Guess:
      return edit::ItemState::Human;
  }
  return std::nullopt;
}

program::Provenance source_provenance(const program::SymbolTable& symbols, int source) {
  if (source == symbols.default_source) return program::Provenance::Default;
  if (source == symbols.analysis_source) return program::Provenance::Analysis;
  if (source == symbols.imported_source) return program::Provenance::Imported;
  if (source == symbols.ai_source) return program::Provenance::AiUnreviewed;
  return program::Provenance::Human;
}

std::string warning_for(program::Provenance p, std::string_view what) {
  switch (p) {
    case program::Provenance::Human:
      return std::format("replaces a {} you wrote", what);
    case program::Provenance::Guess:
      return std::format("replaces your guess at its {}", what);
    case program::Provenance::Imported:
      return std::format("replaces an imported {}", what);
    case program::Provenance::AiReviewed:
      return std::format("replaces a reviewed AI {}", what);
    case program::Provenance::AiUnreviewed:
      return std::format("replaces an unreviewed AI {}", what);
    case program::Provenance::Analysis:
      return std::format("replaces analysis's {}", what);
    case program::Provenance::Default:
      break;
  }
  return {};
}

std::string source_text(program::Provenance p) {
  switch (p) {
    case program::Provenance::Default:
      return "default";
    case program::Provenance::Analysis:
      return "analysis";
    case program::Provenance::Imported:
      return "imported";
    case program::Provenance::AiUnreviewed:
    case program::Provenance::AiReviewed:
      return "ai";
    case program::Provenance::Human:
    case program::Provenance::Guess:
      return "user";
  }
  return "user";
}

/// Ticks a proposal, or not, as the AI row allows replacing what's there; and says what made it.
void judge(Proposal& p, program::Provenance now, const edit::OverwriteRow& row, std::string_view what) {
  p.previous_source = source_text(now);
  const auto state = state_of(now);
  if (!state || row.allows(*state)) return;
  p.checked = false;
  p.warning = warning_for(now, what);
}

Value text(std::string s) { return Value::text(std::move(s)); }

/// A variable of the function, as the decompile has it (or as stored, without one).
struct FoundVariable {
  std::string name, type, storage;
  program::Provenance name_state = program::Provenance::Default;
  program::Provenance type_state = program::Provenance::Default;
  std::string mapped;                           ///< the decompile's storage, serialized, for an item to find it by
  std::optional<program::Address> first_use;   ///< and where it's first used
};

/// A decompiler variable's storage and first use for its item: the decompiler numbers the names it
/// makes up (uVar1, uVar2, ...), and once one of a function's variables has a name of its own the
/// rest are numbered again, so the name alone finds another variable, or none, by the time the
/// item applies after another.
void add_mapping(Value::Object& fields, const FoundVariable& v) {
  if (v.mapped.empty()) return;
  fields.push_back({"storage", text(v.mapped)});
  if (v.first_use) fields.push_back({"first_use", text(v.first_use->str())});
}

std::optional<FoundVariable> find_variable(const ActionSubject& s, std::string_view name) {
  const listing::ListingModel& model = *s.model;
  const program::Function& f = *s.function;
  const program::RegisterModel& registers = model.program().registers();
  // A stored variable's source says whose name it is, unless an AI's record of it says more.
  const auto states = [&](FoundVariable& v) {
    for (const auto* list : {&f.params, &f.locals}) {
      for (const program::Variable& stored : *list) {
        if (program::storage_string(stored.storage, registers) != v.storage) continue;
        v.name_state = v.type_state = source_provenance(model.symbols(), stored.source);
      }
    }
    if (auto r = listing::recorded_provenance(model, f.entry, program::about_variable(v.storage))) v.name_state = *r;
    if (auto r = listing::recorded_provenance(model, f.entry, listing::about_variable_type(v.storage))) v.type_state = *r;
  };
  if (s.decompiled != nullptr && !s.decompiled->lines.empty()) {
    for (const decomp::HighSymbol& h : s.decompiled->locals.symbols) {
      if (h.is_hidden || h.category == 1 || h.name != name) continue;
      FoundVariable v{h.name, decomp::high_type_name(h.type), program::storage_string(h.storage, registers)};
      v.mapped = program::serialize_storage(h.storage);
      v.first_use = h.first_use;
      states(v);
      return v;
    }
    return std::nullopt;
  }
  for (const auto* list : {&f.params, &f.locals}) {
    for (const program::Variable& stored : *list) {
      if (stored.name != name) continue;
      FoundVariable v{stored.name, program::var_type_name(model.types(), stored.type), program::storage_string(stored.storage, registers)};
      states(v);
      return v;
    }
  }
  return std::nullopt;
}

std::string shown(program::Address a) { return program::ghidra_address_string(a); }

std::string function_name(const ActionSubject& s) {
  return s.function->symbol != nullptr ? s.model->symbols().name(*s.function->symbol) : shown(s.function->entry);
}

bool in_body(const program::Function& f, program::Address a) {
  return std::ranges::any_of(f.body, [&](const auto& r) { return r.first.space == a.space && r.first <= a && a <= r.second; });
}

void read_names(const json& answer, const ActionSubject& s, const edit::OverwriteRow& row, ReadAnswer& out) {
  const listing::ListingModel& model = *s.model;
  const program::Function& f = *s.function;
  const std::string current = function_name(s);
  if (const auto fn = answer.find("function"); fn != answer.end() && fn->is_object()) {
    const std::string proposed = text_of(*fn, "name");
    if (!identifier(proposed)) {
      out.dropped.push_back(std::format("the function's name \"{}\" isn't a C identifier", proposed));
    } else if (proposed == current) {
      out.dropped.push_back(std::format("the function's name {} is what it has", proposed));
    } else if (f.symbol == nullptr) {
      out.dropped.push_back("the function has no symbol to rename");
    } else {
      Proposal p;
      p.item = ai_item("rename", {{"address", text(f.entry.str())}, {"name", text(current)}, {"new_name", text(proposed)}}, *fn);
      p.kind = "Rename function";
      p.at = f.entry;
      p.about = program::about_name(f.symbol->id);
      p.where = shown(f.entry);
      p.now = current;
      p.proposed = proposed;
      p.confidence = confidence_of(*fn);
      p.reason = text_of(*fn, "reason");
      judge(p, model.symbols().provenance(*f.symbol), row, "name");
      out.proposals.push_back(std::move(p));
    }
  }
  std::set<std::string> taken;
  for (const json& v : answer.value("variables", json::array())) {
    if (!v.is_object()) continue;
    const std::string old = text_of(v, "old"), proposed = text_of(v, "new");
    if (!identifier(proposed)) {
      out.dropped.push_back(std::format("{}'s name \"{}\" isn't a C identifier", old, proposed));
      continue;
    }
    if (proposed == old) continue;
    const auto found = find_variable(s, old);
    if (!found) {
      out.dropped.push_back(std::format("there's no variable {} in {}", old, current));
      continue;
    }
    if (!taken.insert(proposed).second) {
      out.dropped.push_back(std::format("{} is proposed for two variables", proposed));
      continue;
    }
    Proposal p;
    const bool high = s.decompiled != nullptr && !s.decompiled->lines.empty();
    Value::Object fields{{"entry", text(f.entry.str())}, {"name", text(old)}, {"new_name", text(proposed)}};
    if (high) add_mapping(fields, *found);
    p.item = ai_item(high ? "high_rename" : "variable_rename", std::move(fields), v);
    p.kind = "Rename variable";
    p.at = f.entry;
    p.about = program::about_variable("@" + proposed);  // its storage once it's stored, as the record applies
    p.where = current + ": " + old;
    p.now = old;
    p.proposed = proposed;
    p.confidence = confidence_of(v);
    p.reason = text_of(v, "reason");
    judge(p, found->name_state, row, "name");
    out.proposals.push_back(std::move(p));
  }
}

/// A signature with `type` for what's before the function's name; without its name in it, the type.
std::string returning(const std::string& type, const std::string& signature, const std::string& name) {
  const std::size_t at = signature.find(name + "(");
  return at == std::string::npos ? type : type + (type.ends_with('*') ? "" : " ") + signature.substr(at);
}

void read_types(const json& answer, const ActionSubject& s, const edit::OverwriteRow& row, ReadAnswer& out) {
  const listing::ListingModel& model = *s.model;
  const program::Function& f = *s.function;
  const std::string current = function_name(s);
  if (const auto r = answer.find("return_type"); r != answer.end() && r->is_object()) {
    const std::string type = text_of(*r, "type");
    const std::string signature = model.signature(f);
    const std::size_t at = signature.find(current + "(");
    if (!type_text(type)) {
      out.dropped.push_back(std::format("the return type \"{}\" isn't a C type", type));
    } else if (at == std::string::npos) {
      out.dropped.push_back("the function's signature doesn't have its name, to put a return type before");
    } else if (signature.substr(0, at) == type + " " || signature.substr(0, at) == type) {
      out.dropped.push_back(std::format("the function returns {} already", type));
    } else {
      Proposal p;
      p.proposed = returning(type, signature, current);
      // The type alone: a whole signature would take back the names given since.
      p.item = ai_item("function_return", {{"entry", text(f.entry.str())}, {"type", text(type)}}, *r);
      p.kind = "Set return type";
      p.at = f.entry;
      p.about = "signature";
      p.where = shown(f.entry);
      p.now = signature;
      p.confidence = confidence_of(*r);
      p.reason = text_of(*r, "reason");
      judge(p, source_provenance(model.symbols(), model.functions().signature_source(f)), row, "signature");
      out.proposals.push_back(std::move(p));
    }
  }
  std::set<std::string> seen;
  for (const json& v : answer.value("variables", json::array())) {
    if (!v.is_object()) continue;
    const std::string name = text_of(v, "name"), type = text_of(v, "type");
    if (!type_text(type)) {
      out.dropped.push_back(std::format("{}'s type \"{}\" isn't a C type", name, type));
      continue;
    }
    const auto found = find_variable(s, name);
    if (!found) {
      out.dropped.push_back(std::format("there's no variable {} in {}", name, current));
      continue;
    }
    if (found->type == type || !seen.insert(name).second) continue;
    Proposal p;
    const bool high = s.decompiled != nullptr && !s.decompiled->lines.empty();
    Value::Object fields{{"entry", text(f.entry.str())}, {"name", text(name)}, {"type", text(type)}};
    if (high) add_mapping(fields, *found);
    p.item = ai_item(high ? "high_retype" : "variable_retype", std::move(fields), v);
    p.kind = "Retype variable";
    p.at = f.entry;
    p.about = listing::about_variable_type("@" + name);
    p.where = current + ": " + name;
    p.now = found->type;
    p.proposed = type;
    p.confidence = confidence_of(v);
    p.reason = text_of(v, "reason");
    judge(p, found->type_state, row, "type");
    out.proposals.push_back(std::move(p));
  }
}

// Suggest Tags: a function_tag item for each tag the function hasn't got.
void read_tags(const json& answer, const ActionSubject& s, ReadAnswer& out) {
  const listing::ListingModel& model = *s.model;
  const program::Function& f = *s.function;
  std::set<std::string> seen(f.tags.begin(), f.tags.end());
  for (const json& t : answer.value("tags", json::array())) {
    if (!t.is_object()) continue;
    std::string tag = text_of(t, "tag");
    while (!tag.empty() && std::isspace(static_cast<unsigned char>(tag.back()))) tag.pop_back();
    while (!tag.empty() && std::isspace(static_cast<unsigned char>(tag.front()))) tag.erase(tag.begin());
    if (tag.empty() || tag.size() > 64 || tag.find('\n') != std::string::npos) {
      out.dropped.push_back("a tag that's empty or not one word or phrase");
      continue;
    }
    if (!seen.insert(tag).second) continue;
    Proposal p;
    p.item = ai_item("function_tag", {{"entry", text(f.entry.str())}, {"tag", text(tag)}, {"on", Value::boolean(true)}}, t);
    p.kind = "Add tag";
    p.at = f.entry;
    p.about = "tag:" + tag;
    p.where = f.symbol != nullptr ? model.symbols().name(*f.symbol) : shown(f.entry);
    p.proposed = tag;
    p.confidence = confidence_of(t);
    p.reason = text_of(t, "reason");
    out.proposals.push_back(std::move(p));
  }
}

void read_comments(const json& answer, const ActionSubject& s, const edit::OverwriteRow& row, ReadAnswer& out) {
  const listing::ListingModel& model = *s.model;
  const program::Function& f = *s.function;
  std::set<std::pair<program::Address, std::string>> seen;
  for (const json& c : answer.value("comments", json::array())) {
    if (!c.is_object()) continue;
    std::string where = text_of(c, "address");
    if (where.starts_with("0x") || where.starts_with("0X")) where = where.substr(2);
    const std::string kind = text_of(c, "kind"), body = text_of(c, "text");
    auto a = changeset::parse_address(model.program(), where);
    if (!a || !in_body(f, *a)) {
      out.dropped.push_back(std::format("a comment's address {} isn't in the function", text_of(c, "address")));
      continue;
    }
    const int column = kind == "eol" ? 0 : kind == "pre" ? 1 : -1;
    if (column < 0 || body.empty()) {
      out.dropped.push_back(std::format("the comment at {} is neither an EOL nor a pre-comment, or says nothing", where));
      continue;
    }
    if (!seen.insert({*a, kind}).second) continue;
    const std::string now = model.comment_at(*a, column).value_or("");
    if (now == body) continue;
    Proposal p;
    p.item = ai_item("comment", {{"address", text(a->str())}, {"kind", text(kind == "eol" ? "EOL" : "PRE")}, {"text", text(body)}}, c);
    p.kind = kind == "eol" ? "EOL comment" : "Pre-comment";
    p.at = *a;
    p.about = program::about_comment(kind);
    p.where = shown(*a);
    p.now = now;
    p.proposed = body;
    p.confidence = confidence_of(c);
    p.reason = text_of(c, "reason");
    if (!now.empty()) {
      const auto recorded = listing::recorded_provenance(model, *a, p.about);
      judge(p, recorded.value_or(program::Provenance::Human), row, "comment");
    }
    out.proposals.push_back(std::move(p));
  }
}

void read_struct(const json& answer, const ActionSubject& s, const edit::OverwriteRow& row, ReadAnswer& out) {
  const program::Function& f = *s.function;
  const std::string name = text_of(answer, "name");
  if (!identifier(name)) {
    out.dropped.push_back(std::format("the structure's name \"{}\" isn't a C identifier", name));
    return;
  }
  const auto target = find_variable(s, s.target);
  if (!target) {
    out.dropped.push_back(std::format("there's no variable {} to point to it", s.target));
    return;
  }
  // Its fields in order, none over another.
  std::vector<std::tuple<std::int64_t, std::string, std::string, std::string>> fields;
  for (const json& field : answer.value("fields", json::array())) {
    if (!field.is_object() || !field.contains("offset") || !field["offset"].is_number_integer()) continue;
    const std::int64_t offset = field["offset"].get<std::int64_t>();
    const std::string field_name = text_of(field, "name"), type = text_of(field, "type");
    if (offset < 0 || offset > 1 << 20 || !identifier(field_name) || !type_text(type)) {
      out.dropped.push_back(std::format("the field \"{}\" at {} isn't a field", field_name, offset));
      continue;
    }
    fields.emplace_back(offset, field_name, type, text_of(field, "comment"));
  }
  std::ranges::sort(fields);
  const auto same_offset = std::ranges::unique(fields, {}, [](const auto& t) { return std::get<0>(t); });
  fields.erase(same_offset.begin(), same_offset.end());
  if (fields.empty()) {
    out.dropped.push_back("the structure has no fields");
    return;
  }
  Value::List members;
  std::string shown = "struct " + name + " {";
  for (const auto& [offset, field_name, type, comment] : fields) {
    Value::Object m{{"type", text(type)}, {"name", text(field_name)}, {"offset", Value::integer(offset)}};
    if (!comment.empty()) m.push_back({"comment", text(comment)});
    members.push_back(Value::object(std::move(m)));
    shown += std::format(" {} {};", type, field_name);
  }
  shown += " }";
  Value::Object define{{"kind", text("struct")}, {"path", text("/" + name)}, {"members", Value::list(std::move(members))}};
  // Its size isn't given to the definition: a structure made at a length has that many bytes
  // already, and a member at an offset inside them overlaps them. It ends after its last field.
  Proposal p;
  p.before.push_back(ai_item("type_define", std::move(define), answer));
  const bool high = s.decompiled != nullptr && !s.decompiled->lines.empty();
  Value::Object retyped{{"entry", text(f.entry.str())}, {"name", text(s.target)}, {"type", text(name + " *")}};
  if (high) add_mapping(retyped, *target);
  p.item = ai_item(high ? "high_retype" : "variable_retype", std::move(retyped), answer);
  p.kind = "Define structure";
  p.at = f.entry;
  p.about = listing::about_variable_type("@" + s.target);
  p.where = function_name(s) + ": " + s.target;
  p.now = target->type;
  p.proposed = shown + " *";
  p.confidence = confidence_of(answer);
  p.reason = text_of(answer, "reason");
  judge(p, target->type_state, row, "type");
  out.proposals.push_back(std::move(p));
}

/// A value as a reader has it: text as it is, a flag as yes or no, bytes in hex.
std::string plain(const Value& v) {
  if (const std::string* t = v.as_text()) return *t;
  if (const bool* on = v.as_bool()) return *on ? "yes" : "no";
  if (const auto n = v.as_int()) return std::to_string(*n);
  if (const Value::Bytes* b = v.as_bytes()) return changeset::to_hex(*b);
  return "…";
}

/// A type definition on one line: "struct header { uint32_t len; char *name; }".
std::string definition_words(const std::string& path, const std::string& kind, const Value* members) {
  std::string out = kind + " " + path.substr(path.rfind('/') + 1);
  if (members == nullptr || members->as_list() == nullptr) return out;
  out += " {";
  for (const Value& m : *members->as_list()) {
    const Value *type = m.find("type"), *name = m.find("name");
    if (type == nullptr) continue;
    const std::string t = plain(*type);
    out += " " + t + (name == nullptr ? "" : (t.ends_with('*') ? "" : " ") + plain(*name)) + ";";
  }
  return out + " }";
}

/// What an op no action makes would do, in a row's words: its kind, what's there now, what comes.
/// `p` has where it is already.
void say_other(Proposal& p, const Item& item, const listing::ListingModel& model, const std::string& function) {
  const auto field = [&](const char* name) { return item.text_or(name, ""); };
  p.proposed.clear();
  if (item.op == "function_tag") {
    const Value* on = item.get("on");
    const bool adds = on == nullptr || on->as_bool() == nullptr || *on->as_bool();
    p.kind = adds ? "Add tag" : "Remove tag";
    (adds ? p.proposed : p.now) = field("tag");
    if (!function.empty()) p.where = function;
  } else if (item.op == "bookmark") {
    p.kind = "Add bookmark";
    p.proposed = !field("comment").empty() ? field("comment") : field("category");
  } else if (item.op == "remove_bookmark") {
    p.kind = "Remove bookmark";
    p.now = field("category");
  } else if (item.op == "type_define") {
    p.kind = "Define type";
    p.where = field("path");
    p.proposed = definition_words(p.where, item.text_or("kind", "type"), item.get("members"));
  } else if (item.op == "create_data") {
    p.kind = "Apply type";
    const Value* define = item.get("define");
    const Value* path = define != nullptr ? define->find("path") : nullptr;
    const std::string type = path != nullptr ? plain(*path) : field("type");
    p.proposed = type.substr(type.rfind('/') + 1);
    if (const auto there = p.at.valid() ? model.data_unit(p.at, {}) : std::nullopt; there && there->type != 0) p.now = model.types().name(there->type);
  } else if (item.op == "function_create" || item.op == "function_create_at" || item.op == "function_create_body") {
    p.kind = "Create function";
    p.proposed = !field("name").empty() || !p.at.valid() ? field("name") : program::default_function_name(model.program(), p.at);
  } else if (item.op == "function_remove") {
    p.kind = "Remove function";
    p.now = function;
  } else if (const Value* hex = item.get("hex"); (item.op == "patch" || item.op == "write_bytes") && hex != nullptr) {
    p.kind = "Patch bytes";
    p.proposed = plain(*hex);
    if (p.at.valid() && hex->as_bytes() != nullptr) p.now = changeset::to_hex(model.bytes(p.at, static_cast<int>(hex->as_bytes()->size())));
  } else {
    // Any other: its name and its fields, but for where it is.
    p.kind = item.op;
    std::ranges::replace(p.kind, '_', ' ');
    if (!p.kind.empty()) p.kind.front() = static_cast<char>(std::toupper(static_cast<unsigned char>(p.kind.front())));
    for (const auto& [name, value] : item.fields) {
      if (name == "entry" || name == "address") continue;
      p.proposed += (p.proposed.empty() ? "" : ", ") + name + " " + plain(value);
    }
  }
}

}  // namespace

const std::vector<ActionSpec>& actions() {
  static const std::vector<ActionSpec> all = make_actions();
  return all;
}

const ActionSpec* find_action(std::string_view id) {
  // Actions renamed, by the ids they had: a batch's or a transcript's record, a script, the
  // command line or an MCP client may name one so.
  static constexpr std::array<std::pair<std::string_view, std::string_view>, 1> kFormerIds = {{{"summarise", "summarize"}}};
  for (const auto& [former, current] : kFormerIds) {
    if (id == former) id = current;
  }
  for (const ActionSpec& a : actions()) {
    if (a.id == id) return &a;
  }
  return nullptr;
}

nlohmann::json target_context(const ActionSubject& subject) {
  if (subject.target.empty() || subject.model == nullptr || subject.function == nullptr) return nullptr;
  const auto found = find_variable(subject, subject.target);
  if (!found) return nullptr;
  return {{"name", found->name}, {"type", found->type}, {"storage", found->storage}};
}

ReadAnswer read_answer(const ActionSpec& action, const nlohmann::json& answer, const ActionSubject& subject, const edit::OverwriteRow& row) {
  ReadAnswer out;
  if (subject.model == nullptr || subject.function == nullptr || !answer.is_object()) return out;
  if (action.id == "name") read_names(answer, subject, row, out);
  if (action.id == "retype") read_types(answer, subject, row, out);
  if (action.id == "comment") read_comments(answer, subject, row, out);
  if (action.id == "tags") read_tags(answer, subject, out);
  if (action.id == "struct") read_struct(answer, subject, row, out);
  return out;
}

changeset::ChangeSet proposals_changeset(std::vector<RunProposal> proposals, bool reviewed, std::string label) {
  changeset::ChangeSet out;
  out.label = std::move(label);
  if (proposals.empty()) return out;
  const RunInfo& first = *proposals.front().run;
  out.origin = "AI " + first.profile + (first.model.empty() ? std::string() : " (" + first.model + ")");
  std::ranges::stable_sort(proposals, {}, [](const RunProposal& p) {
    const std::string_view about = p.proposal->about;
    return about == "signature" ? 0 : about.starts_with("vartype:") ? 1 : about.starts_with("var:") ? 3 : 2;
  });
  std::vector<Item> last;
  for (const auto& [p, run] : proposals) {
    for (const Item& i : p->before) out.items.push_back(i);
    out.items.push_back(p->item);
    program::ProvenanceRecord r;
    r.ai = true;
    r.reviewed = reviewed;
    r.model = run->model;
    r.profile = run->profile;
    r.client = run->client;
    r.run = run->run;
    r.time = run->time;
    r.reason = p->reason;
    r.previous = p->now;
    r.previous_source = p->previous_source;
    r.confidence = p->confidence;
    if (p->about.empty()) continue;  // nothing for a record to be of
    Item record;
    record.op = "provenance_set";
    record.fields = {{"address", text(p->at.str())}, {"about", text(p->about)}, {"record", text(r.to_json())}};
    (p->about == "signature" ? last : out.items).push_back(std::move(record));
  }
  std::ranges::move(last, std::back_inserter(out.items));
  return out;
}

changeset::ChangeSet proposals_changeset(const std::vector<const Proposal*>& proposals, const RunInfo& run, bool reviewed, std::string label) {
  std::vector<RunProposal> all;
  for (const Proposal* p : proposals) all.push_back({p, &run});
  changeset::ChangeSet out = proposals_changeset(std::move(all), reviewed, std::move(label));
  out.origin = "AI " + run.profile + (run.model.empty() ? std::string() : " (" + run.model + ")");
  return out;
}

ReadAnswer proposals_from_changeset(const changeset::ChangeSet& changes, const listing::ListingModel& model, const edit::OverwriteRow& row, bool own_sources) {
  ReadAnswer out;
  const program::Program& program = model.program();
  const auto field = [](const Item& i, const char* name) {
    const Value* v = i.get(name);
    return v != nullptr && v->as_text() != nullptr ? *v->as_text() : std::string();
  };
  const auto address = [&](const Item& i, const char* name) -> std::optional<program::Address> {
    const std::string t = field(i, name);
    if (t.empty()) return std::nullopt;
    auto a = changeset::parse_address(program, t);
    return a ? std::optional(*a) : std::nullopt;
  };
  for (const Item& item : changes.items) {
    Proposal p;
    p.item = item;
    if (!own_sources) p.item.source = changeset::Source::Ai;
    const auto entry = address(item, "entry");
    const program::Function* f = entry ? model.function_at(*entry) : nullptr;
    const std::string fn = f != nullptr && f->symbol != nullptr ? model.symbols().name(*f->symbol) : std::string();
    const auto variable_state = [&](const std::string& name, bool type) {
      if (f == nullptr) return program::Provenance::Default;
      for (const auto* list : {&f->params, &f->locals}) {
        for (const program::Variable& v : *list) {
          if (v.name != name) continue;
          if (auto r = listing::recorded_provenance(model, f->entry, (type ? "vartype:@" : "var:@") + name)) return *r;
          return source_provenance(model.symbols(), v.source);
        }
      }
      return program::Provenance::Default;
    };
    if (item.op == "rename") {
      const auto at = address(item, "address");
      if (!at) {
        out.dropped.push_back("a rename at " + field(item, "address") + ", which isn't an address of the program");
        continue;
      }
      p.at = *at;
      p.where = shown(*at);
      p.now = field(item, "name");
      p.proposed = field(item, "new_name");
      const auto symbols = model.symbols_at(*at);
      const auto named = std::ranges::find_if(symbols, [&](const auto& s) { return s.name == p.now; });
      p.kind = named != symbols.end() && named->function ? "Rename function" : "Rename label";
      if (named != symbols.end()) {
        p.about = program::about_name(named->id);
        if (const program::Symbol* s = model.symbols().find(named->id)) judge(p, model.symbols().provenance(*s), row, "name");
      }
    } else if (item.op == "create_label" && address(item, "address")) {
      p.kind = "Create label";
      p.at = *address(item, "address");
      p.where = shown(p.at);
      p.proposed = field(item, "name");
      p.about = "name:@" + p.proposed;
    } else if ((item.op == "high_rename" || item.op == "variable_rename") && entry) {
      p.kind = "Rename variable";
      p.at = *entry;
      p.now = field(item, "name");
      p.proposed = field(item, "new_name");
      p.where = fn + ": " + p.now;
      p.about = program::about_variable("@" + p.proposed);
      judge(p, variable_state(p.now, false), row, "name");
    } else if (item.op == "high_retype" && entry) {
      p.kind = "Retype variable";
      p.at = *entry;
      const std::string name = field(item, "name");
      p.where = fn + ": " + name;
      p.proposed = field(item, "type");
      // What it's stored as; a variable only the decompiler has isn't stored.
      if (f != nullptr) {
        for (const auto* list : {&f->params, &f->locals}) {
          for (const program::Variable& v : *list) {
            if (v.name == name) p.now = program::var_type_name(model.types(), v.type);
          }
        }
      }
      p.about = listing::about_variable_type("@" + name);
      judge(p, variable_state(name, true), row, "type");
    } else if ((item.op == "signature" || item.op == "function_return") && entry && f != nullptr) {
      p.kind = item.op == "signature" ? "Set signature" : "Set return type";
      p.at = *entry;
      p.where = shown(*entry);
      p.now = model.signature(*f);
      p.proposed = item.op == "signature" ? field(item, "text") : returning(field(item, "type"), p.now, fn);
      p.about = "signature";
      judge(p, source_provenance(model.symbols(), model.functions().signature_source(*f)), row, "signature");
    } else if (item.op == "comment") {
      const auto at = address(item, "address");
      if (!at) {
        out.dropped.push_back("a comment at " + field(item, "address") + ", which isn't an address of the program");
        continue;
      }
      std::string kind = field(item, "kind");
      std::ranges::transform(kind, kind.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
      const int column = kind == "eol" ? 0 : kind == "pre" ? 1 : kind == "post" ? 2 : kind == "plate" ? 3 : 4;
      p.kind = kind == "eol" ? "EOL comment" : kind == "pre" ? "Pre-comment" : kind == "post" ? "Post-comment" : kind == "plate" ? "Plate comment" : "Repeatable comment";
      p.at = *at;
      p.where = shown(*at);
      p.now = model.comment_at(*at, column).value_or("");
      p.proposed = field(item, "text");
      p.about = program::about_comment(kind);
      if (!p.now.empty()) judge(p, listing::recorded_provenance(model, *at, p.about).value_or(program::Provenance::Human), row, "comment");
    } else {
      if (const auto at = entry ? entry : address(item, "address")) {
        p.at = *at;
        p.where = shown(*at);
      }
      say_other(p, item, model, fn);
    }
    out.proposals.push_back(std::move(p));
  }
  return out;
}

changeset::ChangeSet review_changeset(const listing::ListingModel& model, const std::vector<std::pair<program::Address, std::string>>& items, bool reviewed,
                                     const std::string& reviewer, std::string label) {
  changeset::ChangeSet out;
  out.label = std::move(label);
  out.origin = "review";
  for (const auto& [at, about_given] : items) {
    const std::optional<std::string> resolved = listing::resolve_about(model, at, about_given);
    if (!resolved) continue;
    const std::string& about = *resolved;
    const program::ProvenanceRecord* r = model.provenance_records().find(at, about);
    if (r == nullptr || !r->ai) continue;
    Item record;
    record.op = "provenance_set";
    if (reviewed) {
      program::ProvenanceRecord now = *r;
      now.reviewed = true;
      now.reviewer = reviewer;
      record.fields = {{"address", text(at.str())}, {"about", text(about)}, {"record", text(now.to_json())}};
    } else {
      // Mark as mine: the record goes, and a name becomes the user's.
      record.fields = {{"address", text(at.str())}, {"about", text(about)}, {"record", Value()}};
      if (about.starts_with("name:")) {
        if (const auto name = listing::provenance_content(model, at, about)) {
          Item source;
          source.op = "symbol_source";
          source.fields = {{"address", text(at.str())}, {"name", text(*name)}, {"source", text("user")}};
          out.items.push_back(std::move(source));
        }
      } else if (about.starts_with("var:")) {
        // A variable's symbol, by its id: its address is its storage's.
        const auto name = listing::provenance_content(model, at, about);
        const program::Function* f = model.function_at(at);
        for (const auto* variables : {f != nullptr ? &f->params : nullptr, f != nullptr ? &f->locals : nullptr}) {
          if (variables == nullptr || !name) continue;
          const auto named = std::ranges::find(*variables, *name, &program::Variable::name);
          if (named == variables->end() || named->symbol == 0) continue;
          Item source;
          source.op = "symbol_source";
          source.fields = {{"address", text(at.str())}, {"name", text(*name)}, {"id", Value::integer(named->symbol)}, {"source", text("user")}};
          out.items.push_back(std::move(source));
          break;
        }
      }
    }
    out.items.push_back(std::move(record));
  }
  return out;
}

changeset::ChangeSet revert_changeset(const listing::ListingModel& model, const std::vector<std::pair<program::Address, std::string>>& items, std::string label) {
  changeset::ChangeSet out;
  out.label = std::move(label);
  out.origin = "revert";
  for (const auto& [at, about_given] : items) {
    const std::optional<std::string> resolved = listing::resolve_about(model, at, about_given);
    if (!resolved) continue;
    const std::string& about = *resolved;
    const program::ProvenanceRecord* r = model.provenance_records().find(at, about);
    if (r == nullptr || !r->ai) continue;
    const std::optional<std::string> now = listing::provenance_content(model, at, about);
    const std::string where = at.str();
    if (about.starts_with("name:")) {
      const program::Symbol* s = model.symbols().find(std::strtoll(about.c_str() + 5, nullptr, 10));
      if (s == nullptr || !now || r->previous.empty()) continue;
      Item rename;
      rename.op = "rename";
      rename.fields = {{"address", text(s->address.str())}, {"name", text(*now)}, {"new_name", text(r->previous)}};
      rename.source = r->previous_source == "analysis" ? changeset::Source::Analysis
                      : r->previous_source == "imported" ? changeset::Source::Imported
                                                         : changeset::Source::User;
      out.items.push_back(std::move(rename));
      if (r->previous_source == "default") {
        Item source;
        source.op = "symbol_source";
        source.fields = {{"address", text(s->address.str())}, {"name", text(r->previous)}, {"source", text("default")}};
        out.items.push_back(std::move(source));
      }
    } else if (about.starts_with("var:")) {
      if (!now || r->previous.empty()) continue;
      Item rename;
      rename.op = "variable_rename";
      rename.fields = {{"entry", text(where)}, {"name", text(*now)}, {"new_name", text(r->previous)}};
      out.items.push_back(std::move(rename));
    } else if (about.starts_with("vartype:")) {
      const std::optional<std::string> name = listing::provenance_content(model, at, "var:" + about.substr(8));
      if (!name || r->previous.empty()) continue;
      Item retype;
      retype.op = "variable_retype";
      retype.fields = {{"entry", text(where)}, {"name", text(*name)}, {"type", text(r->previous)}};
      out.items.push_back(std::move(retype));
    } else if (about == "signature") {
      if (r->previous.empty()) continue;
      Item signature;
      signature.op = "signature";
      signature.fields = {{"entry", text(where)}, {"text", text(r->previous)}};
      out.items.push_back(std::move(signature));
    } else if (about.starts_with("comment:")) {
      std::string kind = about.substr(8);
      std::ranges::transform(kind, kind.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
      Item comment;
      comment.op = "comment";
      comment.fields = {{"address", text(where)}, {"kind", text(kind)}, {"text", r->previous.empty() ? Value() : text(r->previous)}};
      out.items.push_back(std::move(comment));
    } else {
      continue;
    }
    Item forget;
    forget.op = "provenance_set";
    forget.fields = {{"address", text(where)}, {"about", text(about)}, {"record", Value()}};
    out.items.push_back(std::move(forget));
  }
  return out;
}

namespace {

/// The object that opens at `start`: to the '}' that closes it; npos where nothing does.
std::size_t object_end(std::string_view text, std::size_t start) {
  int depth = 0;
  bool quoted = false, escaped = false;
  for (std::size_t i = start; i < text.size(); ++i) {
    const char c = text[i];
    if (quoted) {
      if (escaped) {
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
      } else if (c == '"') {
        quoted = false;
      }
      continue;
    }
    if (c == '"') quoted = true;
    if (c == '{') ++depth;
    if (c == '}' && --depth == 0) return i + 1;
  }
  return std::string_view::npos;
}

/// What models get wrong in JSON put right: a backslash that starts no escape doubled (a path, a
/// byte of a string shown as it is), a raw line break or tab in a string escaped, a comma before
/// a closing bracket dropped.
std::string mended(std::string_view text) {
  std::string out;
  out.reserve(text.size() + 16);
  bool quoted = false;
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (quoted) {
      if (c == '\\') {
        const char next = i + 1 < text.size() ? text[i + 1] : '\0';
        const bool unicode = next == 'u' && i + 5 < text.size() &&
                             std::ranges::all_of(text.substr(i + 2, 4), [](char h) { return std::isxdigit(static_cast<unsigned char>(h)) != 0; });
        if (unicode || (next != '\0' && std::string_view("\"\\/bfnrt").find(next) != std::string_view::npos)) {
          out += c;
          out += next;
          ++i;
        } else {
          out += "\\\\";
        }
        continue;
      }
      if (c == '\n' || c == '\t' || c == '\r') {
        out += c == '\n' ? "\\n" : c == '\t' ? "\\t" : "\\r";
        continue;
      }
      if (c == '"') quoted = false;
      out += c;
      continue;
    }
    if (c == '"') quoted = true;
    if (c == ',') {
      const std::size_t after = text.find_first_not_of(" \t\r\n", i + 1);
      if (after != std::string_view::npos && (text[after] == '}' || text[after] == ']')) continue;
    }
    out += c;
  }
  return out;
}

/// JSON as it is, else mended.
json parse_leniently(std::string_view text) {
  json j = json::parse(text, nullptr, false);
  return j.is_discarded() ? json::parse(mended(text), nullptr, false) : j;
}

}  // namespace

Result<nlohmann::json> answer_json(std::string_view text) {
  json whole = json::parse(text, nullptr, false);
  if (!whole.is_discarded()) return whole;
  if (text.find('{') == std::string_view::npos) return fail(Errc::Parse, "the answer has no JSON object in it");
  // A fenced block that says it's JSON is the answer; else the first object in it that parses:
  // words before it may have braces of their own (C does).
  for (std::size_t fence = text.find("```json"); fence != std::string_view::npos; fence = text.find("```json", fence + 1)) {
    const std::size_t open = text.find('{', fence);
    if (open == std::string_view::npos) break;
    if (const std::size_t end = object_end(text, open); end != std::string_view::npos) {
      if (json found = parse_leniently(text.substr(open, end - open)); found.is_object()) return found;
    }
  }
  bool closed = false;
  for (std::size_t open = text.find('{'); open != std::string_view::npos; open = text.find('{', open + 1)) {
    const std::size_t end = object_end(text, open);
    if (end == std::string_view::npos) continue;
    closed = true;
    json found = parse_leniently(text.substr(open, end - open));
    if (found.is_object() && !found.empty()) return found;
  }
  return fail(Errc::Parse, closed ? "the answer's JSON doesn't parse" : "the answer's JSON object isn't closed");
}

const ActionSpec* card_action(std::string_view id) {
  static const std::vector<ActionSpec> cards = [] {
    using Answer = ActionSpec::Answer;
    const json texts = {{"type", "array"}, {"items", kText}};
    const json citations = {{"type", "array"}, {"items", object_schema({{"n", {{"type", "integer"}}}, {"at", texts}}, {"n", "at"})}};
    const json explain = object_schema({{"summary", kText},
                                        {"takes", {{"type", "array"}, {"items", object_schema({{"name", kText}, {"what", kText}}, {"name", "what"})}}},
                                        {"returns", {{"type", "array"}, {"items", object_schema({{"value", kText}, {"means", kText}}, {"value", "means"})}}},
                                        {"changes", {{"type", "array"}, {"items", object_schema({{"what", kText}, {"how", kText}}, {"what", "how"})}}},
                                        {"calls", texts},
                                        {"worth_a_look", {{"anyOf", json::array({kText, {{"type", "null"}}})}}},
                                        {"detail", kText},
                                        {"confidence", kConfidence},
                                        {"citations", citations},
                                        {"follow_ups", texts}},
                                       {"summary"});
    const json finding = object_schema({{"severity", {{"type", "string"}, {"enum", {"high", "medium", "low"}}}},
                                        {"title", kText},
                                        {"detail", kText},
                                        {"at", texts},
                                        {"confidence", kConfidence}},
                                       {"severity", "title"});
    const json vulnerabilities = object_schema({{"summary", kText}, {"findings", {{"type", "array"}, {"items", finding}}}, {"follow_ups", texts}}, {"findings"});
    std::vector<ActionSpec> out{{"explain", "Explain", "explain_card", Answer::Json, true, false, explain},
                                {"vulnerabilities", "Vulnerabilities", "vulnerabilities_card", Answer::Json, true, false, vulnerabilities}};
    for (ActionSpec& a : out) a.lenient = true;
    return out;
  }();
  const auto it = std::ranges::find(cards, id, &ActionSpec::id);
  return it != cards.end() ? &*it : nullptr;
}

std::string card_markdown(std::string_view id, const nlohmann::json& answer) {
  const auto text = [&](const json& j, const char* key) { return j.is_object() && j.contains(key) && j[key].is_string() ? j[key].get<std::string>() : std::string(); };
  std::string out;
  const auto line = [&](const std::string& s) {
    if (!s.empty()) out += s + "\n\n";
  };
  line(text(answer, "summary"));
  if (id == "explain") {
    const auto rows = [&](const char* key, const char* label, const char* a, const char* b) {
      const auto it = answer.find(key);
      if (it == answer.end() || !it->is_array() || it->empty()) return;
      std::string said = std::string("**") + label + ":** ";
      bool first = true;
      for (const json& r : *it) {
        said += (first ? "" : "; ") + (r.is_string() ? "`" + r.get<std::string>() + "`" : "`" + text(r, a) + "` " + text(r, b));
        first = false;
      }
      line(said);
    };
    rows("takes", "Takes", "name", "what");
    rows("returns", "Returns", "value", "means");
    rows("changes", "Changes", "what", "how");
    rows("calls", "Calls", "", "");
    if (const std::string look = text(answer, "worth_a_look"); !look.empty()) line("> [!WARNING]\n> " + look);
    line(text(answer, "detail"));
  } else if (id == "vulnerabilities") {
    if (const auto f = answer.find("findings"); f != answer.end() && f->is_array()) {
      for (const json& finding : *f) {
        std::string severity = text(finding, "severity");
        for (char& c : severity) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        std::string at;
        if (const auto a = finding.find("at"); a != finding.end() && a->is_array()) {
          for (const json& x : *a) {
            if (x.is_string()) at += (at.empty() ? " (at `" : ", `") + x.get<std::string>() + "`";
          }
          if (!at.empty()) at += ")";
        }
        line("### " + (severity.empty() ? std::string() : severity + ": ") + text(finding, "title"));
        line(text(finding, "detail") + at);
      }
    }
  }
  while (!out.empty() && out.back() == '\n') out.pop_back();
  return out;
}

Result<void> check_shape(const ActionSpec& action, const nlohmann::json& answer) {
  if (!answer.is_object()) return fail(Errc::Parse, "the answer isn't a JSON object");
  const auto list_of = [&](const char* key, std::vector<const char*> required) -> Result<void> {
    const auto it = answer.find(key);
    if (it == answer.end()) return fail(Errc::Parse, std::format("it has no \"{}\" list", key));
    if (!it->is_array()) return fail(Errc::Parse, std::format("\"{}\" isn't a list", key));
    for (const json& e : *it) {
      if (!e.is_object()) return fail(Errc::Parse, std::format("an item of \"{}\" isn't an object", key));
      for (const char* r : required) {
        if (!e.contains(r)) return fail(Errc::Parse, std::format("an item of \"{}\" has no \"{}\"", key, r));
      }
    }
    return {};
  };
  if (action.id == triage_action().id) {
    if (auto r = triage_answer(answer); !r) return std::unexpected(r.error());
    return {};
  }
  // The cards: Explain's sentence, Vulnerabilities' findings.
  if (action.answer == ActionSpec::Answer::Json && action.id == "explain") {
    if (!answer.contains("summary") || !answer["summary"].is_string()) return fail(Errc::Parse, "it has no \"summary\"");
    return {};
  }
  if (action.answer == ActionSpec::Answer::Json && action.id == "vulnerabilities") return list_of("findings", {"severity", "title"});
  if (action.answer == ActionSpec::Answer::Json && action.id == "triage") {
    if (!answer.contains("summary") || !answer["summary"].is_string()) return fail(Errc::Parse, "it has no \"summary\"");
    return {};
  }
  if (action.id == "name") return list_of("variables", {"old", "new"});
  if (action.id == "retype") return list_of("variables", {"name", "type"});
  if (action.id == "comment") return list_of("comments", {"address", "kind", "text"});
  if (action.id == "tags") return list_of("tags", {"tag"});
  if (action.id == "struct") {
    if (!answer.contains("name") || !answer["name"].is_string()) return fail(Errc::Parse, "it has no \"name\"");
    return list_of("fields", {"offset", "name", "type"});
  }
  if (action.id == type_action().id) {
    // Members or values, either may be left out.
    for (const auto& [key, required] : {std::pair{"members", std::vector<const char*>{"name"}}, std::pair{"values", std::vector<const char*>{"value", "name"}}}) {
      if (!answer.contains(key)) continue;
      if (auto r = list_of(key, required); !r) return r;
    }
    if (const auto name = answer.find("name"); name != answer.end() && !name->is_string() && !name->is_null()) return fail(Errc::Parse, "its \"name\" isn't text");
  }
  return {};
}

Result<std::pair<nlohmann::json, std::vector<std::string>>> action_messages(const ActionRequest& request) {
  if (request.action == nullptr || request.prompts == nullptr) return fail(Errc::InvalidArgument, "an action and its prompts are needed");
  json context = request.context;
  context["with_addresses"] = request.action->addresses;
  const auto render = [&](const json& c) { return request.prompts->messages(request.action->prompt, c); };
  // A thread's conversation before it goes as it is: the action's context fits beside it.
  int carried = 0;
  for (const json& m : request.history) {
    if (const auto c = m.find("content"); c != m.end() && c->is_string()) carried += estimate_tokens(c->get<std::string>()) + 8;
  }
  const int budget = request.options.max_tokens > 0 ? request.options.max_tokens
                     : request.context_window > 0   ? request.context_window - answer_budget(request.options.answer_tokens, request.context_window)
                                                    : 0;
  // A type's context is cut down its own way: its functions from the last; a graph's
  // its own: the blocks' disassembly, then the C.
  const bool of_type = request.action->id == type_action().id;
  const bool of_graph = request.action->graph;
  if (budget > 0) {
    const auto measure = [&](const json& c) -> Result<int> {
      auto messages = render(c);
      if (!messages) return std::unexpected(messages.error());
      int n = carried;
      for (const json& m : *messages) n += estimate_tokens(m["content"].get<std::string>()) + 8;
      return n;
    };
    auto fitted = of_type    ? fit_type_context(std::move(context), budget, measure)
                  : of_graph ? fit_graph_context(std::move(context), budget, measure)
                             : fit_context(std::move(context), budget, measure);
    if (!fitted) return std::unexpected(fitted.error());
    context = std::move(*fitted);
  }
  auto messages = render(context);
  if (!messages) return std::unexpected(messages.error());
  if (!request.also.empty() && !messages->empty() && messages->back()["content"].is_string()) {
    messages->back()["content"] = messages->back()["content"].get<std::string>() + "\n\nThe user adds: " + request.also;
  }
  if (!request.history.empty()) {
    json spliced = json::array();
    std::size_t at = 0;
    for (; at < messages->size() && (*messages)[at].value("role", "") == "system"; ++at) spliced.push_back((*messages)[at]);
    for (const json& m : request.history) spliced.push_back(m);
    for (; at < messages->size(); ++at) spliced.push_back((*messages)[at]);
    *messages = std::move(spliced);
  }
  std::vector<std::string> truncated;
  const json* cut = nullptr;
  if (of_type || of_graph) {
    if (const auto t = context.find("truncated"); t != context.end()) cut = &*t;
  } else if (const auto fn = context.find("function"); fn != context.end() && fn->contains("truncated")) {
    cut = &(*fn)["truncated"];
  }
  if (cut != nullptr && cut->is_array()) {
    for (const json& t : *cut) {
      if (t.is_string()) truncated.push_back(t.get<std::string>());
    }
  }
  return std::pair{std::move(*messages), std::move(truncated)};
}

struct ActionRun::State : std::enable_shared_from_this<ActionRun::State> {
  std::shared_ptr<Client> client;
  ActionRequest request;
  Client::OnDelta on_delta;
  Done done;
  ActionResult result;
  std::mutex mutex;
  Client::Ticket ticket = 0;
  bool canceled = false;

  /// Done, with what every attempt spent.
  void finish(Result<ActionResult> r) {
    const Usage spent = result.usage;
    done(std::move(r), spent);
  }

  void ask() {
    ChatRequest chat;
    chat.messages = result.messages;
    chat.stream = request.stream;
    chat.max_tokens = answer_budget(request.options.answer_tokens, request.context_window);
    if (request.action->answer != ActionSpec::Answer::Text && request.capabilities.json_schema && !request.action->schema.is_null()) {
      chat.response_format = {{"type", "json_schema"}, {"json_schema", {{"name", request.action->id}, {"schema", request.action->schema}}}};
    }
    ++result.attempts;
    {
      std::lock_guard lock(mutex);
      if (canceled) {
        finish(fail(Errc::Canceled, "the action was stopped"));
        return;
      }
    }
    // Not under the lock: a chat that ends at once answers on this thread.
    const Client::Ticket started = client->chat(std::move(chat), on_delta, [self = shared_from_this()](Result<ChatResult> r) { self->answered(std::move(r)); });
    bool stop = false;
    {
      std::lock_guard lock(mutex);
      ticket = started;
      stop = canceled;
    }
    if (stop) client->cancel(started);  // canceled while it started
  }

  void answered(Result<ChatResult> r) {
    if (!r) {
      finish(std::unexpected(r.error()));
      return;
    }
    result.usage.prompt_tokens += r->usage.prompt_tokens;
    result.usage.completion_tokens += r->usage.completion_tokens;
    result.usage.cached_tokens += r->usage.cached_tokens;
    result.model = r->model;
    result.text = r->content;
    result.reasoning = r->reasoning;
    if (request.action->answer == ActionSpec::Answer::Text) {
      finish(std::move(result));
      return;
    }
    auto parsed = answer_json(r->content);
    Result<void> shape = parsed ? check_shape(*request.action, *parsed) : Result<void>(std::unexpected(parsed.error()));
    // Wrapped in an object of its own ({"brief": {…}}): what's in it, where that's of the shape.
    if (!shape && parsed && parsed->is_object() && parsed->size() == 1 && parsed->begin()->is_object() && check_shape(*request.action, *parsed->begin())) {
      json inside = *parsed->begin();
      parsed = std::move(inside);
      shape = {};
    }
    if (shape) {
      result.answer = std::move(*parsed);
      finish(std::move(result));
      return;
    }
    // Cut off at its limit (a reasoning model's thinking can take all of it): asking again would
    // end the same way.
    if (r->finish_reason == "length") {
      finish(fail(Errc::Parse, "the answer was cut off at its limit of " + std::to_string(answer_budget(request.options.answer_tokens, request.context_window)) +
                                   " tokens (ai.context.answer_tokens) before its JSON was whole" +
                                   (r->reasoning.empty() ? std::string() : ", the model's reasoning taking most of them")));
      return;
    }
    if (result.attempts >= 2) {
      // A card's: its words, as they came.
      if (request.action->lenient) {
        finish(std::move(result));
        return;
      }
      finish(fail(Errc::Parse, "the answer wasn't JSON of the shape asked, twice: " + shape.error().message));
      return;
    }
    // Once more, told what was wrong: parsed, validated and retried with the error.
    result.messages.push_back({{"role", "assistant"}, {"content", r->content}});
    result.messages.push_back({{"role", "user"}, {"content", "That isn't JSON of the shape asked for (" + shape.error().message + "). Answer again with the JSON alone."}});
    ask();
  }
};

std::shared_ptr<ActionRun> ActionRun::start(std::shared_ptr<Client> client, ActionRequest request, Client::OnDelta on_delta, Done done) {
  auto run = std::make_shared<ActionRun>();
  run->state_ = std::make_shared<State>();
  State& s = *run->state_;
  s.client = std::move(client);
  s.on_delta = std::move(on_delta);
  s.done = std::move(done);
  auto messages = action_messages(request);
  s.request = std::move(request);
  if (!messages) {
    s.done(std::unexpected(messages.error()), Usage{});
    return run;
  }
  s.result.messages = std::move(messages->first);
  s.result.truncated = std::move(messages->second);
  s.ask();
  return run;
}

void ActionRun::cancel() {
  if (state_ == nullptr) return;
  Client::Ticket ticket = 0;
  {
    std::lock_guard lock(state_->mutex);
    state_->canceled = true;
    ticket = state_->ticket;
  }
  if (ticket != 0) state_->client->cancel(ticket);
}

std::string caution(const Proposal& p) { return p.missing_type.empty() ? p.warning : p.missing_type + " isn't a type of this program"; }

nlohmann::json proposal_to_json(const Proposal& p, const std::string& at, const std::string& entry) {
  nlohmann::json before = nlohmann::json::array();
  for (const changeset::Item& b : p.before) before.push_back(nlohmann::json::parse(changeset::item_to_json(b)));
  nlohmann::json out = {{"item", nlohmann::json::parse(changeset::item_to_json(p.item))},
          {"before", std::move(before)},
          {"kind", p.kind},
          {"at", at},
          {"entry", entry},
          {"about", p.about},
          {"where", p.where},
          {"now", p.now},
          {"proposed", p.proposed},
          {"confidence", p.confidence},
          {"reason", p.reason},
          {"checked", p.checked},
          {"warning", p.warning},
          {"previous_source", p.previous_source}};
  if (p.member_offset) out["member_offset"] = *p.member_offset;
  if (!p.missing_type.empty()) out["missing_type"] = p.missing_type;
  return out;
}

std::optional<KeptProposal> proposal_from_json(const nlohmann::json& j) {
  if (!j.is_object() || !j.contains("item")) return std::nullopt;
  auto item = changeset::item_from_json(j["item"].dump());
  if (!item) return std::nullopt;
  KeptProposal out;
  out.proposal.item = std::move(*item);
  for (const nlohmann::json& b : json_array(j, "before")) {
    auto parsed = changeset::item_from_json(b.dump());
    if (!parsed) return std::nullopt;
    out.proposal.before.push_back(std::move(*parsed));
  }
  out.proposal.kind = json_field(j, "kind", "");
  out.at = json_field(j, "at", "");
  out.entry = json_field(j, "entry", "");
  out.proposal.about = json_field(j, "about", "");
  out.proposal.where = json_field(j, "where", "");
  out.proposal.now = json_field(j, "now", "");
  out.proposal.proposed = json_field(j, "proposed", "");
  out.proposal.confidence = json_field(j, "confidence", -1);
  out.proposal.reason = json_field(j, "reason", "");
  out.proposal.checked = json_field(j, "checked", true);
  out.proposal.warning = json_field(j, "warning", "");
  out.proposal.missing_type = json_field(j, "missing_type", "");
  out.proposal.previous_source = json_field(j, "previous_source", "");
  if (const auto offset = j.find("member_offset"); offset != j.end() && offset->is_number_integer()) out.proposal.member_offset = offset->get<std::int64_t>();
  return out;
}

}  // namespace geryon::ai
