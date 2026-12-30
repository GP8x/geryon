#include "geryon/compare/match_store.hh"

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <utility>

#include <nlohmann/json.hpp>

#include "geryon/base/file.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/program/program.hh"

namespace geryon::compare {

namespace {

using json = nlohmann::json;
using program::Address;

constexpr int kFormat = 1;

[[nodiscard]] std::uint64_t fnv1a(std::string_view text) {
  std::uint64_t h = 0xcbf29ce484222325ULL;
  for (const char c : text) {
    h ^= static_cast<unsigned char>(c);
    h *= 0x100000001b3ULL;
  }
  return h;
}

[[nodiscard]] std::optional<PairState> state_named(std::string_view id) {
  for (const PairState s : {PairState::Found, PairState::Accepted, PairState::Rejected}) {
    if (pair_state_id(s) == id) return s;
  }
  return std::nullopt;
}

[[nodiscard]] KeptSummary summary_of(const json& j) {
  KeptSummary out;
  out.a_id = j.value("a_id", "");
  out.b_id = j.value("b_id", "");
  out.a_name = j.value("a_name", "");
  out.b_name = j.value("b_name", "");
  out.a_state = j.value("a_state", "");
  out.b_state = j.value("b_state", "");
  out.created = j.value("created", std::int64_t{0});
  if (const auto it = j.find("pairs"); it != j.end() && it->is_array()) {
    for (const json& p : *it) {
      ++out.pairs;
      const std::string state = p.value("state", "found");
      out.accepted += state == "accepted" ? 1 : 0;
      out.rejected += state == "rejected" ? 1 : 0;
    }
  }
  return out;
}

}  // namespace

std::string_view pair_state_id(PairState s) {
  switch (s) {
    case PairState::Found: return "found";
    case PairState::Accepted: return "accepted";
    case PairState::Rejected: return "rejected";
  }
  return "found";
}

std::vector<FunctionMatch> KeptMatches::matched() const {
  std::vector<FunctionMatch> out;
  for (const KeptPair& p : pairs) {
    if (p.state != PairState::Rejected) out.push_back(p.match);
  }
  return out;
}

MatchOptions KeptMatches::decided(MatchOptions options) const {
  for (const KeptPair& p : pairs) {
    if (p.state == PairState::Rejected) {
      options.excluded.emplace_back(p.match.a, p.match.b);
    } else if (p.state == PairState::Accepted || p.match.by == Matcher::Manual || p.match.by == Matcher::Imported) {
      options.fixed.push_back(p.match);
    }
  }
  return options;
}

KeptMatches KeptMatches::rematched(const ProgramMatch& fresh) const {
  KeptMatches out = kept_from(fresh, a_id, b_id);
  out.a_name = a_name;
  out.b_name = b_name;
  std::map<std::pair<std::string, std::string>, PairState> decided;
  for (const KeptPair& p : pairs) {
    if (p.state != PairState::Found) decided[{p.match.a.str(), p.match.b.str()}] = p.state;
  }
  for (KeptPair& p : out.pairs) {
    if (const auto it = decided.find({p.match.a.str(), p.match.b.str()}); it != decided.end()) p.state = it->second;
  }
  // The rejected stay rejected, though no matcher made them this time.
  std::set<std::pair<std::string, std::string>> present;
  for (const KeptPair& p : out.pairs) present.emplace(p.match.a.str(), p.match.b.str());
  for (const KeptPair& p : pairs) {
    if (p.state == PairState::Rejected && !present.contains({p.match.a.str(), p.match.b.str()})) out.pairs.push_back(p);
  }
  std::ranges::stable_sort(out.pairs, {}, [](const KeptPair& p) { return p.match.a; });
  return out;
}

KeptMatches kept_from(const ProgramMatch& match, std::string a_id, std::string b_id) {
  KeptMatches out;
  out.a_id = std::move(a_id);
  out.b_id = std::move(b_id);
  for (const FunctionMatch& f : match.functions) out.pairs.push_back({f, PairState::Found});
  out.data = match.data;
  out.only_a = match.only_a;
  out.only_b = match.only_b;
  out.found = match.found;
  return out;
}

std::string program_key(const std::filesystem::path& project_gpr, const std::string& file_id, const std::filesystem::path& first_gpr) {
  std::error_code ec;
  if (project_gpr.empty()) return std::filesystem::weakly_canonical(file_id, ec).string();
  const std::filesystem::path here = std::filesystem::weakly_canonical(project_gpr, ec);
  if (!first_gpr.empty() && here == std::filesystem::weakly_canonical(first_gpr, ec)) return file_id;
  return here.string() + "::" + file_id;
}

std::filesystem::path matches_file(const std::filesystem::path& sidecar, const std::string& a_id, const std::string& b_id) {
  char name[24];
  std::snprintf(name, sizeof name, "%016llx", static_cast<unsigned long long>(fnv1a(a_id + "\n" + b_id)));
  return sidecar / "matches" / (std::string(name) + ".json");
}

Result<void> keep_matches(const std::filesystem::path& sidecar, const KeptMatches& kept) {
  json j;
  j["format"] = kFormat;
  j["a_id"] = kept.a_id;
  j["b_id"] = kept.b_id;
  j["a_name"] = kept.a_name;
  j["b_name"] = kept.b_name;
  j["a_state"] = kept.a_state;
  j["b_state"] = kept.b_state;
  j["created"] = kept.created;
  json pairs = json::array();
  for (const KeptPair& p : kept.pairs) {
    pairs.push_back({{"a", p.match.a.str()},
                     {"b", p.match.b.str()},
                     {"by", std::string(matcher_id(p.match.by))},
                     {"similarity", p.match.similarity},
                     {"confidence", p.match.confidence},
                     {"state", std::string(pair_state_id(p.state))}});
  }
  j["pairs"] = std::move(pairs);
  json data = json::array();
  for (const DataMatch& d : kept.data) data.push_back({d.a.str(), d.b.str()});
  j["data"] = std::move(data);
  for (const auto& [key, list] : {std::pair{"only_a", &kept.only_a}, std::pair{"only_b", &kept.only_b}}) {
    json out = json::array();
    for (const Address& at : *list) out.push_back(at.str());
    j[key] = std::move(out);
  }
  json found = json::object();
  for (int i = 0; i < kMatchers; ++i) found[std::string(matcher_id(static_cast<Matcher>(i)))] = kept.found[static_cast<std::size_t>(i)];
  j["found"] = std::move(found);
  return write_file_atomic(matches_file(sidecar, kept.a_id, kept.b_id), j.dump(1, ' ', false, json::error_handler_t::replace));
}

Result<KeptMatches> read_matches(const std::filesystem::path& sidecar, const std::string& a_id, const std::string& b_id, const program::Program& a,
                                 const program::Program& b) {
  auto text = read_text_file(matches_file(sidecar, a_id, b_id));
  if (!text) return fail(Errc::NotFound, "no matches kept for these programs");
  const json j = json::parse(*text, nullptr, false);
  if (j.is_discarded() || !j.is_object()) return fail(Errc::Parse, "the kept matches can't be read");
  if (j.value("format", 0) > kFormat) return fail(Errc::Unsupported, "the kept matches are of a newer Geryon's format");
  if (j.value("a_id", "") != a_id || j.value("b_id", "") != b_id) return fail(Errc::NotFound, "no matches kept for these programs");
  const KeptSummary about = summary_of(j);
  KeptMatches out;
  out.a_id = a_id;
  out.b_id = b_id;
  out.a_name = about.a_name;
  out.b_name = about.b_name;
  out.a_state = about.a_state;
  out.b_state = about.b_state;
  out.created = about.created;
  const auto at = [](const program::Program& p, const json& v) -> std::optional<Address> {
    if (!v.is_string()) return std::nullopt;
    auto parsed = changeset::parse_address(p, v.get<std::string>());
    return parsed ? std::optional(*parsed) : std::nullopt;
  };
  if (const auto it = j.find("pairs"); it != j.end() && it->is_array()) {
    for (const json& p : *it) {
      if (!p.is_object()) continue;
      const auto x = at(a, p.value("a", json()));
      const auto y = at(b, p.value("b", json()));
      const auto by = matcher_named(p.value("by", ""));
      const auto state = state_named(p.value("state", "found"));
      if (!x || !y || !by || !state) {
        ++out.dropped;
        continue;
      }
      KeptPair kept;
      kept.match.a = *x;
      kept.match.b = *y;
      kept.match.by = *by;
      kept.match.similarity = p.value("similarity", 0.0);
      kept.match.confidence = p.value("confidence", 0.0);
      kept.state = *state;
      out.pairs.push_back(kept);
    }
  }
  if (const auto it = j.find("data"); it != j.end() && it->is_array()) {
    for (const json& d : *it) {
      if (!d.is_array() || d.size() != 2) continue;
      const auto x = at(a, d[0]);
      const auto y = at(b, d[1]);
      if (x && y) out.data.push_back({*x, *y});
    }
  }
  for (const auto& [key, side, list] : {std::tuple{"only_a", &a, &out.only_a}, std::tuple{"only_b", &b, &out.only_b}}) {
    if (const auto it = j.find(key); it != j.end() && it->is_array()) {
      for (const json& v : *it) {
        if (const auto x = at(*side, v)) list->push_back(*x);
      }
    }
  }
  if (const auto it = j.find("found"); it != j.end() && it->is_object()) {
    for (int i = 0; i < kMatchers; ++i) out.found[static_cast<std::size_t>(i)] = it->value(std::string(matcher_id(static_cast<Matcher>(i))), 0);
  }
  return out;
}

std::vector<KeptSummary> list_matches(const std::filesystem::path& sidecar) {
  std::vector<KeptSummary> out;
  std::error_code ec;
  for (const auto& file : std::filesystem::directory_iterator(sidecar / "matches", ec)) {
    if (file.path().extension() != ".json") continue;
    auto text = read_text_file(file.path());
    if (!text) continue;
    const json j = json::parse(*text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) continue;
    out.push_back(summary_of(j));
  }
  std::ranges::sort(out, [](const KeptSummary& x, const KeptSummary& y) { return x.created != y.created ? x.created > y.created : x.a_id + x.b_id < y.a_id + y.b_id; });
  return out;
}

Result<void> forget_matches(const std::filesystem::path& sidecar, const std::string& a_id, const std::string& b_id) {
  std::error_code ec;
  const std::filesystem::path file = matches_file(sidecar, a_id, b_id);
  if (!std::filesystem::remove(file, ec) && !ec) return fail(Errc::NotFound, "no matches kept for these programs");
  if (ec) return fail(Errc::Io, "can't remove " + file.string() + ": " + ec.message());
  return {};
}

}  // namespace geryon::compare
