#include "geryon/copy/markup.hh"

#include <algorithm>
#include <map>

#include <nlohmann/json.hpp>

#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::copy {

namespace {

using program::Address;

/// getCommentAsArray (StringUtilities.toLines): the lines, none for "".
std::vector<std::string> lines_of(const std::string& text) {
  std::vector<std::string> out;
  if (text.empty()) return out;
  std::size_t from = 0;
  while (true) {
    const std::size_t nl = text.find('\n', from);
    out.push_back(text.substr(from, nl == std::string::npos ? std::string::npos : nl - from));
    if (nl == std::string::npos) break;
    from = nl + 1;
  }
  return out;
}

/// getCodeUnitAt: none inside another code unit, or out of memory.
bool code_unit_at(const listing::ListingModel& m, Address a) {
  if (m.program().block_at(a) == nullptr) return false;
  const auto unit = m.defined_unit(a);
  return !unit || unit->first == a;
}

MarkupVariable variable(const listing::ListingModel& m, const program::Variable& v) {
  MarkupVariable out;
  out.name = v.name;
  out.source = m.symbols().source_name(v.source);
  out.first_use = v.first_use;
  if (const auto offset = v.storage.stack_offset(); v.storage.is_stack() && offset) out.stack_offset = *offset;
  if (!v.storage.varnodes.empty()) out.storage = v.storage.varnodes.front().address.str();
  if (v.symbol != 0) {
    if (const program::Symbol* s = m.symbols().find(v.symbol); s != nullptr && s->comment) out.comment = *s->comment;
  }
  return out;
}

}  // namespace

std::vector<MarkupInfo> markup_infos(const listing::ListingModel& m, const program::AddressSet& set, bool labels, bool comments) {
  std::vector<MarkupInfo> list;
  if (set.empty()) return list;
  const Address start = set.ranges().front().first;
  std::map<Address, std::size_t> map;
  // getInfoFromMap: each code unit's info once, in the order they come.
  const auto info_at = [&](Address a) -> MarkupInfo& {
    auto [it, made] = map.try_emplace(a, list.size());
    if (made) {
      MarkupInfo info;
      info.index = static_cast<std::int64_t>(a.offset - start.offset);
      list.push_back(std::move(info));
    }
    return list[it->second];
  };
  if (labels) {
    // getFunctions: those starting in the set, by entry.
    std::vector<const program::Function*> functions;
    for (const program::Function& f : m.functions().all()) {
      if (!f.external && set.contains(f.entry)) functions.push_back(&f);
    }
    std::ranges::sort(functions, {}, &program::Function::entry);
    for (const program::Function* f : functions) {
      MarkupInfo& info = info_at(f->entry);
      info.function_name = f->symbol != nullptr ? m.symbols().name(*f->symbol) : std::string();
      // getVariables(STACK_VARIABLE_FILTER), then the rest of getAllVariables: parameters (the
      // auto ones first), then locals; a thunk's are its thunked function's.
      const program::Function& owner = m.functions().resolved(*f);
      std::vector<program::Variable> all = m.functions().parameters(owner);
      for (program::Variable& v : m.functions().local_variables(owner)) all.push_back(std::move(v));
      for (const program::Variable& v : all) {
        if (v.storage.is_stack()) info.stack.push_back(variable(m, v));
      }
      for (const program::Variable& v : all) {
        if (!v.storage.is_stack()) info.vars.push_back(variable(m, v));
      }
    }
    // getLabels: the primary symbols in the set, and getSymbols at each (by id, the primary
    // swapped into the first place).
    std::map<Address, std::vector<const program::Symbol*>> at;
    for (const program::Symbol& s : m.symbols().all()) {
      if (s.address.valid() && s.address.space != nullptr && s.address.space->is_memory() && set.contains(s.address) && s.type != m.symbols().parameter_type &&
          s.type != m.symbols().local_type) {
        at[s.address].push_back(&s);
      }
    }
    for (auto& [a, symbols] : at) {
      std::ranges::sort(symbols, {}, &program::Symbol::id);
      const auto primary = std::ranges::find_if(symbols, [&](const program::Symbol* s) { return m.symbols().primary(*s); });
      if (primary == symbols.end()) continue;  // only a dynamic one
      std::iter_swap(symbols.begin(), primary);
      MarkupInfo& info = info_at(a);
      // setSymbols.
      info.primary.reset();
      info.function_scope.clear();
      info.others.clear();
      for (const program::Symbol* s : symbols) {
        MarkupSymbol one{m.symbols().name(*s), m.symbols().source_name(s->source)};
        if (m.symbols().primary(*s)) {
          info.primary = std::move(one);
          info.primary_function = s->type == m.symbols().function_type;
        } else if (s->type == m.symbols().function_type) {
          info.function_scope.push_back(std::move(one));
        } else {
          info.others.push_back(std::move(one));
        }
      }
    }
  }
  if (comments) {
    // getComments: the code units with a comments record, in order.
    for (const auto& [first, last] : set.ranges()) {
      for (std::optional<Address> a = m.next_comment(first); a && a->space == first.space && *a <= last; a = m.next_comment(Address{a->space, a->offset + 1})) {
        if (!code_unit_at(m, *a)) continue;
        bool any = false;
        std::array<std::vector<std::string>, 5> found;
        for (int kind = 0; kind < 5; ++kind) {
          // getCommentAsArray: data with no EOL comment of its own gives its component's.
          std::optional<std::string> text = m.comment_at(*a, kind);
          if (!text && kind == 0) text = m.component_comment_at(*a);
          if (text) {
            found[static_cast<std::size_t>(kind)] = lines_of(*text);
            any = true;
          }
        }
        if (!any) continue;
        MarkupInfo& info = info_at(*a);
        for (std::size_t k = 0; k < 5; ++k) {
          if (!found[k].empty()) info.comments[k] = std::move(found[k]);
        }
        if (a->offset == last.offset) break;
      }
    }
  }
  return list;
}

std::string markup_json(const std::vector<MarkupInfo>& infos, bool labels, bool comments) {
  using nlohmann::json;
  const auto symbol = [](const MarkupSymbol& s) { return json{{"name", s.name}, {"source", s.source}}; };
  const auto var = [](const MarkupVariable& v) {
    json j{{"name", v.name}, {"source", v.source}, {"first_use", v.first_use}};
    if (!v.storage.empty()) j["storage"] = v.storage;
    j["stack_offset"] = v.stack_offset;
    j["comment"] = v.comment ? json(*v.comment) : json(nullptr);
    return j;
  };
  json list = json::array();
  for (const MarkupInfo& i : infos) {
    json j{{"index", i.index}};
    if (i.dynamic) j["dynamic"] = true;
    if (i.primary) {
      j["primary"] = symbol(*i.primary);
      j["primary_function"] = i.primary_function;
    }
    json scope = json::array(), others = json::array();
    for (const MarkupSymbol& s : i.function_scope) scope.push_back(symbol(s));
    for (const MarkupSymbol& s : i.others) others.push_back(symbol(s));
    j["function_scope"] = std::move(scope);
    j["others"] = std::move(others);
    static constexpr std::array<const char*, 5> kKinds = {"eol", "pre", "post", "plate", "repeatable"};
    for (std::size_t k = 0; k < 5; ++k) {
      if (!i.comments[k].empty()) j[kKinds[k]] = i.comments[k];
    }
    if (i.function_name) {
      json stack = json::array(), vars = json::array();
      for (const MarkupVariable& v : i.stack) stack.push_back(var(v));
      for (const MarkupVariable& v : i.vars) vars.push_back(var(v));
      j["function"] = json{{"name", *i.function_name}, {"stack", std::move(stack)}, {"vars", std::move(vars)}};
    }
    list.push_back(std::move(j));
  }
  return json{{"format", "geryon-markup/1"}, {"labels", labels}, {"comments", comments}, {"infos", std::move(list)}}.dump();
}

Result<Markup> parse_markup(std::string_view text) {
  using nlohmann::json;
  const json j = json::parse(text, nullptr, false);
  if (j.is_discarded() || !j.is_object() || j.value("format", "") != "geryon-markup/1" || !j.contains("infos") || !j["infos"].is_array()) {
    return fail(Errc::Parse, "not Geryon's labels and comments");
  }
  Markup out;
  out.labels = j.value("labels", true);
  out.comments = j.value("comments", true);
  try {
    const auto symbol = [](const json& s) { return MarkupSymbol{s.at("name").get<std::string>(), s.value("source", "USER_DEFINED")}; };
    const auto var = [](const json& v) {
      MarkupVariable out;
      out.name = v.at("name").get<std::string>();
      out.source = v.value("source", "USER_DEFINED");
      out.first_use = v.value("first_use", 0);
      out.stack_offset = v.value("stack_offset", std::int64_t{0});
      out.storage = v.value("storage", "");
      if (v.contains("comment") && v["comment"].is_string()) out.comment = v["comment"].get<std::string>();
      return out;
    };
    for (const json& i : j["infos"]) {
      MarkupInfo info;
      info.index = i.at("index").get<std::int64_t>();
      info.dynamic = i.value("dynamic", false);
      if (i.contains("primary")) {
        info.primary = symbol(i["primary"]);
        info.primary_function = i.value("primary_function", false);
      }
      for (const json& s : i.value("function_scope", json::array())) info.function_scope.push_back(symbol(s));
      for (const json& s : i.value("others", json::array())) info.others.push_back(symbol(s));
      static constexpr std::array<const char*, 5> kKinds = {"eol", "pre", "post", "plate", "repeatable"};
      for (std::size_t k = 0; k < 5; ++k) {
        if (i.contains(kKinds[k])) info.comments[k] = i[kKinds[k]].get<std::vector<std::string>>();
      }
      if (i.contains("function")) {
        const json& f = i["function"];
        info.function_name = f.at("name").get<std::string>();
        for (const json& v : f.value("stack", json::array())) info.stack.push_back(var(v));
        for (const json& v : f.value("vars", json::array())) info.vars.push_back(var(v));
      }
      out.infos.push_back(std::move(info));
    }
  } catch (const json::exception& e) {
    return fail(Errc::Parse, std::string("not Geryon's labels and comments: ") + e.what());
  }
  return out;
}

}  // namespace geryon::copy
