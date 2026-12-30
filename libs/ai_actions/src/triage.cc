#include "geryon/ai/triage.hh"

#include <algorithm>
#include <cmath>

#include "geryon/compare/graph_diff.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"

namespace geryon::ai {

using nlohmann::json;

const std::vector<std::string_view>& triage_kinds() {
  static const std::vector<std::string_view> kinds = {"cosmetic", "refactor", "behavior", "security"};
  return kinds;
}

Result<TriageAnswer> triage_answer(const json& answer) {
  if (!answer.is_object()) return fail(Errc::Parse, "the answer isn't a JSON object");
  TriageAnswer out;
  const auto kind = answer.find("kind");
  if (kind == answer.end() || !kind->is_string()) return fail(Errc::Parse, "it has no \"kind\"");
  out.kind = kind->get<std::string>();
  if (out.kind == "behaviour") out.kind = "behavior";  // as answers kept before were spelled
  if (std::ranges::find(triage_kinds(), out.kind) == triage_kinds().end()) return fail(Errc::Parse, "its \"kind\" is none of cosmetic, refactor, behavior, security");
  const auto interest = answer.find("interest");
  if (interest == answer.end() || !interest->is_number()) return fail(Errc::Parse, "it has no \"interest\"");
  const double i = interest->get<double>();
  if (i < 0 || i > 3 || std::floor(i) != i) return fail(Errc::Parse, "its \"interest\" isn't 0, 1, 2 or 3");
  out.interest = static_cast<int>(i);
  const auto line = answer.find("line");
  if (line == answer.end() || !line->is_string()) return fail(Errc::Parse, "it has no \"line\"");
  out.line = line->get<std::string>();
  const auto confidence = answer.find("confidence");
  if (confidence == answer.end() || !confidence->is_number()) return fail(Errc::Parse, "it has no \"confidence\"");
  out.confidence = confidence->get<double>();
  if (out.confidence < 0 || out.confidence > 1) return fail(Errc::Parse, "its \"confidence\" isn't from 0 to 1");
  return out;
}

json triage_json(const TriageAnswer& answer) {
  return {{"kind", answer.kind}, {"interest", answer.interest}, {"line", answer.line}, {"confidence", answer.confidence}};
}

const ActionSpec& triage_action() {
  static const ActionSpec spec = [] {
    json kinds = json::array();
    for (const std::string_view k : triage_kinds()) kinds.push_back(std::string(k));
    json schema = {{"type", "object"},
                   {"properties",
                    {{"kind", {{"type", "string"}, {"enum", kinds}}},
                     {"interest", {{"type", "integer"}, {"minimum", 0}, {"maximum", 3}}},
                     {"line", {{"type", "string"}}},
                     {"confidence", {{"type", "number"}, {"minimum", 0}, {"maximum", 1}}}}},
                   {"required", {"kind", "interest", "line", "confidence"}},
                   {"additionalProperties", false}};
    return ActionSpec{"compare.triage", "Triage the Changes", "compare_triage", ActionSpec::Answer::Json, false, false, std::move(schema), true};
  }();
  return spec;
}

Result<json> pair_context(listing::ListingModel& a, const program::Function& fa, const decomp::DecodedFunction* da, listing::ListingModel& b,
                          const program::Function& fb, const decomp::DecodedFunction* db, const GraphContextOptions& options) {
  auto d = compare::diff_graphs({&a, &fa}, {&b, &fb});
  if (!d) return std::unexpected(d.error());
  const compare::FunctionDiff& rows = d->rows;
  CompareCounts counts{rows.same, rows.changed, rows.only_a, rows.only_b, rows.similarity(), CompareCounts::Blocks{d->identical, d->changed, d->only_a, d->only_b}};
  return compare_context({&a, &fa, da}, {&b, &fb, db}, counts, options);
}

}  // namespace geryon::ai
