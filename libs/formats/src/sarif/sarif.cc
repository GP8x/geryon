// SARIF 2.1.0 logs: see sarif.hh.

#include "geryon/formats/sarif.hh"

#include <exception>
#include <string>

#include <nlohmann/json.hpp>

namespace geryon::formats::sarif {

namespace {

using json = nlohmann::json;

struct TooDeep : std::exception {};

const json* member(const json& j, std::string_view key) {
  if (!j.is_object()) return nullptr;
  const auto it = j.find(key);
  return it == j.end() ? nullptr : &*it;
}

std::optional<std::string> text(const json& j, std::string_view key) {
  const json* m = member(j, key);
  if (m == nullptr || !m->is_string()) return std::nullopt;
  return m->get<std::string>();
}

std::optional<std::int64_t> integer(const json& j, std::string_view key) {
  const json* m = member(j, key);
  if (m == nullptr) return std::nullopt;
  if (m->is_number_integer()) return m->get<std::int64_t>();
  if (m->is_number_unsigned()) return static_cast<std::int64_t>(m->get<std::uint64_t>());  // as Java's long holds it
  return std::nullopt;
}

/// A message object's text (text, else markdown).
std::optional<std::string> message_text(const json* m) {
  if (m == nullptr) return std::nullopt;
  if (auto t = text(*m, "text")) return t;
  return text(*m, "markdown");
}

Address address_of(const json& j) {
  Address a;
  a.absolute = integer(j, "absoluteAddress");
  a.relative = integer(j, "relativeAddress");
  a.offset_from_parent = integer(j, "offsetFromParent");
  a.length = integer(j, "length");
  a.index = integer(j, "index");
  a.parent_index = integer(j, "parentIndex");
  a.name = text(j, "name");
  a.fully_qualified_name = text(j, "fullyQualifiedName");
  a.kind = text(j, "kind");
  return a;
}

LogicalLocation logical_of(const json& j) {
  LogicalLocation l;
  l.name = text(j, "name");
  l.fully_qualified_name = text(j, "fullyQualifiedName");
  l.decorated_name = text(j, "decoratedName");
  l.kind = text(j, "kind");
  l.index = integer(j, "index");
  l.parent_index = integer(j, "parentIndex");
  return l;
}

Location location_of(const json& j) {
  Location l;
  if (const json* p = member(j, "physicalLocation"); p != nullptr && p->is_object()) {
    if (const json* a = member(*p, "artifactLocation"); a != nullptr && a->is_object()) {
      ArtifactLocation art;
      art.uri = text(*a, "uri");
      art.uri_base_id = text(*a, "uriBaseId");
      art.index = integer(*a, "index");
      l.artifact = std::move(art);
    }
    if (const json* r = member(*p, "region"); r != nullptr && r->is_object()) {
      Region region;
      region.start_line = integer(*r, "startLine");
      region.start_column = integer(*r, "startColumn");
      region.end_line = integer(*r, "endLine");
      region.end_column = integer(*r, "endColumn");
      region.byte_offset = integer(*r, "byteOffset");
      region.byte_length = integer(*r, "byteLength");
      if (const json* s = member(*r, "snippet")) region.snippet = message_text(s);
      l.region = std::move(region);
    }
    if (const json* a = member(*p, "address"); a != nullptr && a->is_object()) l.address = address_of(*a);
  }
  if (const json* ls = member(j, "logicalLocations"); ls != nullptr && ls->is_array()) {
    for (const json& e : *ls) {
      if (e.is_object()) l.logical.push_back(logical_of(e));
    }
  }
  l.message = message_text(member(j, "message"));
  return l;
}

std::vector<Location> locations_of(const json& j, std::string_view key) {
  std::vector<Location> out;
  if (const json* ls = member(j, key); ls != nullptr && ls->is_array()) {
    for (const json& e : *ls) {
      if (e.is_object()) out.push_back(location_of(e));
    }
  }
  return out;
}

/// Message strings' "{0}" … replaced by their arguments.
std::string with_arguments(std::string format, const json* arguments) {
  if (arguments == nullptr || !arguments->is_array()) return format;
  std::string out;
  for (std::size_t i = 0; i < format.size(); ++i) {
    if (format[i] == '{' && i + 2 < format.size()) {
      const std::size_t close = format.find('}', i);
      if (close != std::string::npos && close - i <= 4) {
        const std::string digits = format.substr(i + 1, close - i - 1);
        if (!digits.empty() && digits.find_first_not_of("0123456789") == std::string::npos) {
          const std::size_t n = std::stoul(digits);
          if (n < arguments->size() && (*arguments)[n].is_string()) {
            out += (*arguments)[n].get<std::string>();
            i = close;
            continue;
          }
        }
      }
    }
    out += format[i];
  }
  return out;
}

Rule rule_of(const json& j) {
  Rule r;
  r.id = text(j, "id").value_or("");
  r.name = text(j, "name");
  r.short_description = message_text(member(j, "shortDescription"));
  r.full_description = message_text(member(j, "fullDescription"));
  r.help = message_text(member(j, "help"));
  r.help_uri = text(j, "helpUri");
  if (const json* m = member(j, "messageStrings"); m != nullptr && m->is_object()) {
    for (const auto& [id, value] : m->items()) {
      if (auto t = message_text(&value)) r.messages.emplace_back(id, *t);
    }
  }
  if (const json* c = member(j, "defaultConfiguration")) r.default_level = text(*c, "level");
  return r;
}

}  // namespace

const Rule* Run::rule_of(const Result& r) const {
  if (r.rule_index && *r.rule_index >= 0 && static_cast<std::size_t>(*r.rule_index) < rules.size()) return &rules[static_cast<std::size_t>(*r.rule_index)];
  if (r.rule_id) {
    for (const Rule& rule : rules) {
      if (rule.id == *r.rule_id) return &rule;
    }
  }
  return nullptr;
}

geryon::Result<Log> read(std::string_view text_in) {
  json doc;
  try {
    doc = json::parse(text_in, [](int depth, json::parse_event_t, json&) {
      if (depth > kMaxDepth) throw TooDeep{};
      return true;
    });
  } catch (const TooDeep&) {
    return fail(Errc::Parse, "the log nests deeper than " + std::to_string(kMaxDepth) + " levels");
  } catch (const json::exception& e) {
    return fail(Errc::Parse, std::string("not JSON: ") + e.what());
  }
  const json* runs = member(doc, "runs");
  if (runs == nullptr || !runs->is_array()) return fail(Errc::Parse, "not a SARIF log: it has no runs");
  Log log;
  log.version = text(doc, "version").value_or("");
  if (!log.version.empty() && log.version != "2.1.0") log.warnings.push_back("SARIF version " + log.version + ", read as 2.1.0");
  for (const json& rj : *runs) {
    if (!rj.is_object()) {
      log.warnings.push_back("a run that isn't an object was left out");
      continue;
    }
    Run run;
    if (const json* tool = member(rj, "tool")) {
      if (const json* driver = member(*tool, "driver")) {
        run.tool = text(*driver, "name").value_or("");
        run.tool_version = text(*driver, "version");
        if (!run.tool_version) run.tool_version = text(*driver, "semanticVersion");
        if (const json* rules = member(*driver, "rules"); rules != nullptr && rules->is_array()) {
          for (const json& r : *rules) {
            if (r.is_object()) run.rules.push_back(rule_of(r));
          }
        }
      }
    }
    if (const json* arts = member(rj, "artifacts"); arts != nullptr && arts->is_array()) {
      for (const json& a : *arts) {
        Artifact art;
        if (const json* loc = member(a, "location")) art.uri = text(*loc, "uri");
        art.source_language = text(a, "sourceLanguage");
        run.artifacts.push_back(std::move(art));
      }
    }
    if (const json* addrs = member(rj, "addresses"); addrs != nullptr && addrs->is_array()) {
      for (const json& a : *addrs) run.addresses.push_back(a.is_object() ? address_of(a) : Address{});
    }
    if (const json* lls = member(rj, "logicalLocations"); lls != nullptr && lls->is_array()) {
      for (const json& l : *lls) run.logical_locations.push_back(l.is_object() ? logical_of(l) : LogicalLocation{});
    }
    if (const json* results = member(rj, "results"); results != nullptr && results->is_array()) {
      for (const json& rr : *results) {
        if (!rr.is_object()) {
          log.warnings.push_back("a result that isn't an object was left out");
          continue;
        }
        sarif::Result r;
        r.rule_id = text(rr, "ruleId");
        r.rule_index = integer(rr, "ruleIndex");
        if (const json* rule = member(rr, "rule"); rule != nullptr && rule->is_object()) {
          if (!r.rule_id) r.rule_id = text(*rule, "id");
          if (!r.rule_index) r.rule_index = integer(*rule, "index");
        }
        r.level = text(rr, "level");
        r.kind = text(rr, "kind");
        const json* message = member(rr, "message");
        if (auto t = message_text(message)) {
          r.message = *t;
        } else if (message != nullptr) {
          // A message by its id, from the rule's message strings.
          if (const auto id = text(*message, "id")) {
            if (const Rule* rule = run.rule_of(r)) {
              for (const auto& [mid, format] : rule->messages) {
                if (mid == *id) r.message = with_arguments(format, member(*message, "arguments"));
              }
            }
          }
        }
        r.locations = locations_of(rr, "locations");
        r.related = locations_of(rr, "relatedLocations");
        if (const json* flows = member(rr, "codeFlows"); flows != nullptr && flows->is_array()) {
          for (const json& f : *flows) {
            CodeFlow flow;
            flow.message = message_text(member(f, "message"));
            if (const json* threads = member(f, "threadFlows"); threads != nullptr && threads->is_array()) {
              for (const json& t : *threads) {
                std::vector<FlowStep> steps;
                if (const json* locs = member(t, "locations"); locs != nullptr && locs->is_array()) {
                  for (const json& s : *locs) {
                    FlowStep step;
                    if (const json* l = member(s, "location"); l != nullptr && l->is_object()) step.location = location_of(*l);
                    step.nesting_level = integer(s, "nestingLevel");
                    step.execution_order = integer(s, "executionOrder");
                    if (const json* kinds = member(s, "kinds"); kinds != nullptr && kinds->is_array()) {
                      for (const json& k : *kinds) {
                        if (k.is_string()) step.kinds.push_back(k.get<std::string>());
                      }
                    }
                    steps.push_back(std::move(step));
                  }
                }
                flow.threads.push_back(std::move(steps));
              }
            }
            r.code_flows.push_back(std::move(flow));
          }
        }
        if (const json* props = member(rr, "properties"); props != nullptr && props->is_object()) {
          for (const auto& [name, value] : props->items()) r.properties.push_back({name, value.is_string() ? value.get<std::string>() : value.dump()});
        }
        for (const char* key : {"fingerprints", "partialFingerprints"}) {
          if (r.fingerprint) break;
          if (const json* fp = member(rr, key); fp != nullptr && fp->is_object() && !fp->empty()) {
            const json& first = fp->begin().value();
            r.fingerprint = first.is_string() ? first.get<std::string>() : first.dump();
          }
        }
        run.results.push_back(std::move(r));
      }
    }
    log.runs.push_back(std::move(run));
  }
  return log;
}

std::string level_of(const Run& run, const sarif::Result& result) {
  if (result.level) return *result.level;
  if (const Rule* rule = run.rule_of(result); rule != nullptr && rule->default_level) return *rule->default_level;
  return "warning";
}

}  // namespace geryon::formats::sarif
