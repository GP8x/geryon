#include "match_cmd.hh"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <tuple>

#include "ai_cmd.hh"
#include "compare_cmd.hh"
#include "geryon/changeset/changeset.hh"
#ifdef GERYON_HAVE_BINDIFF_RESULTS
#include "geryon/bindiff/bindiff_file.hh"
#endif
#include "geryon/compare/compare_settings.hh"
#include "geryon/compare/match_store.hh"
#include "geryon/compare/port.hh"
#include "geryon/compare/program_match.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

std::string json_string(std::string_view text) {
  std::string out = "\"";
  for (const char c : text) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(c);
        }
    }
  }
  return out + "\"";
}

std::string name_at(listing::ListingModel& m, program::Address at) {
  const program::Function* f = m.function_at(at);
  return f != nullptr && f->symbol != nullptr ? m.symbols().name(*f->symbol) : at.str();
}

/// A program as kept matches know it: its id (its file id in its project, else where it is), its
/// name, what it is now (its version), and its project's sidecar, where it's in one.
struct Keyed {
  std::string id, name, state;
  std::filesystem::path sidecar;
};
Result<Keyed> key_of(const std::string& target, const std::string& path, const std::string& first_gpr) {
  Keyed out;
  std::error_code ec;
  if (path.empty() || std::filesystem::path(target).extension() != ".gpr") {
    out.id = compare::program_key({}, target, first_gpr);
    out.name = std::filesystem::path(target).filename().string();
    out.state = std::to_string(std::filesystem::file_size(target, ec));
    return out;
  }
  auto locator = project::Locator::from_path(target);
  if (!locator) return std::unexpected(locator.error());
  auto opened = project::Project::open(*locator);
  if (!opened) return std::unexpected(opened.error());
  const auto file = (*opened)->real_file(path);
  if (!file) return fail(Errc::NotFound, "no file " + path + " in " + target);
  out.id = compare::program_key(locator->marker(), file->item.file_id.value_or(file->path), first_gpr.empty() ? locator->marker() : std::filesystem::path(first_gpr));
  out.name = file->path;
  out.state = "version " + std::to_string(file->item.version);
  out.sidecar = locator->sidecar();
  return out;
}

}  // namespace

int run_match(const settings::Store& store, const MatchArgs& args) {
  compare::MatchOptions options = compare::match_options(store);
  if (!args.only.empty()) {
    options.enabled.fill(false);
    for (const std::string& id : args.only) {
      const auto m = compare::matcher_named(id);
      if (!m || *m >= compare::Matcher::Manual) {
        return report(Error{Errc::InvalidArgument, "no matcher " + id + ": exact_bytes, exact_instructions, names, references, calls, structure"});
      }
      options.enabled[static_cast<std::size_t>(*m)] = true;
    }
  }
  if (args.min_function_size >= 0) options.min_function_size = args.min_function_size;
  compare::PortOptions port = compare::port_options(store);
  if (!args.port_signature.empty()) {
    if (args.port_signature == "none") {
      port.signature = compare::PortOptions::Signature::None;
    } else if (args.port_signature == "skeleton") {
      port.signature = compare::PortOptions::Signature::Skeleton;
    } else if (args.port_signature == "full") {
      port.signature = compare::PortOptions::Signature::Full;
    } else {
      return report(Error{Errc::InvalidArgument, "--port-signature is none, skeleton or full"});
    }
  }
  if (!args.port_variables.empty()) {
    if (args.port_variables == "none") {
      port.variables = compare::PortOptions::Variables::None;
    } else if (args.port_variables == "skeleton") {
      port.variables = compare::PortOptions::Variables::Skeleton;
    } else if (args.port_variables == "full") {
      port.variables = compare::PortOptions::Variables::Full;
    } else {
      return report(Error{Errc::InvalidArgument, "--port-variables is none, skeleton or full"});
    }
  }
  options.similarity = !args.no_similarity;
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto a = open_compared(store, args.target, args.a, *languages, *install.selected->profile, *guids);
  if (!a) return report(a.error());
  auto b = open_compared(store, args.b_target.empty() ? args.target : args.b_target, args.b, *languages, *install.selected->profile, *guids);
  if (!b) return report(b.error());
  // The decisions kept for these two programs, in the first one's project.
  std::optional<Keyed> key_a, key_b;
  std::optional<compare::KeptMatches> kept;
  if (std::filesystem::path(args.target).extension() == ".gpr") {
    auto ka = key_of(args.target, args.a, "");
    if (!ka) return report(ka.error());
    auto kb = key_of(args.b_target.empty() ? args.target : args.b_target, args.b, args.target);
    if (!kb) return report(kb.error());
    key_a = *ka;
    key_b = *kb;
    if (!args.fresh) {
      auto read = compare::read_matches(key_a->sidecar, key_a->id, key_b->id, *a->program, *b->program);
      if (read) {
        kept = std::move(*read);
        if (kept->a_state != key_a->state || kept->b_state != key_b->state) std::fprintf(stderr, "the kept decisions are from before the programs last changed\n");
      } else if (read.error().code != Errc::NotFound) {
        return report(read.error());
      }
    }
  } else if (args.keep) {
    return report(Error{Errc::InvalidArgument, "--keep needs the first program in a project"});
  }
  // The decisions given now, over what's kept.
  // A pair accepted or rejected keeps what the match it's from said of it; one it didn't have,
  // and one made by hand, is the user's own.
  for (const auto& [list, state, own] : {std::tuple{&args.accept, compare::PairState::Accepted, false}, std::tuple{&args.reject, compare::PairState::Rejected, false},
                                         std::tuple{&args.manual, compare::PairState::Accepted, true}}) {
    for (const std::string& given : *list) {
      const auto eq = given.find('=');
      if (eq == std::string::npos) return report(Error{Errc::InvalidArgument, "a decision is <a entry>=<b entry>, not " + given});
      auto x = changeset::parse_address(*a->program, given.substr(0, eq));
      auto y = changeset::parse_address(*b->program, given.substr(eq + 1));
      if (!x) return report(x.error());
      if (!y) return report(y.error());
      if (a->model->function_at(*x) == nullptr || b->model->function_at(*y) == nullptr) return report(Error{Errc::NotFound, "no function at both ends of " + given});
      if (!kept) kept = compare::kept_from({}, key_a ? key_a->id : "", key_b ? key_b->id : "");
      compare::KeptPair decided;
      decided.match.a = *x;
      decided.match.b = *y;
      decided.match.by = compare::Matcher::Manual;
      for (const compare::KeptPair& p : kept->pairs) {
        if (!own && p.match.a == *x && p.match.b.str() == y->str()) decided.match = p.match;
      }
      decided.state = state;
      std::erase_if(kept->pairs, [&](const compare::KeptPair& p) { return p.match.a == *x && p.match.b.str() == y->str(); });
      kept->pairs.push_back(decided);
    }
  }
  if (kept) options = kept->decided(options);
  // A BinDiff result's pairs, taken before any matcher, as another tool's.
  if (!args.import_bindiff.empty()) {
#ifdef GERYON_HAVE_BINDIFF_RESULTS
    auto file = bindiff::read_bindiff(args.import_bindiff);
    if (!file) return report(file.error());
    for (const std::string& p : file->problems) std::fprintf(stderr, "%s: %s\n", args.import_bindiff.c_str(), p.c_str());
    const bindiff::ImportedPairs imported = bindiff::imported_pairs(*file, *a->model, *b->model);
    if (imported.missing > 0) std::fprintf(stderr, "%d of its pairs have no function at one end here, left out\n", imported.missing);
    options.fixed.insert(options.fixed.end(), imported.pairs.begin(), imported.pairs.end());
#else
    return report(Error{Errc::Unsupported, "this geryon-cli was built without Qt's SQL module: no .BinDiff files"});
#endif
  }
  auto matched = compare::match_programs(*a->model, *b->model, options);
  if (!matched) return report(matched.error());
  compare::KeptMatches now = kept ? kept->rematched(*matched) : compare::kept_from(*matched, key_a ? key_a->id : "", key_b ? key_b->id : "");
  if (args.keep) {
    now.a_name = key_a->name;
    now.b_name = key_b->name;
    now.a_state = key_a->state;
    now.b_state = key_b->state;
    now.created = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    if (auto r = compare::keep_matches(key_a->sidecar, now); !r) return report(r.error());
    std::fprintf(stderr, "kept in %s\n", compare::matches_file(key_a->sidecar, now.a_id, now.b_id).string().c_str());
  }
  if (kept) {
    int accepted = 0, rejected = 0;
    for (const compare::KeptPair& p : now.pairs) {
      accepted += p.state == compare::PairState::Accepted ? 1 : 0;
      rejected += p.state == compare::PairState::Rejected ? 1 : 0;
    }
    std::fprintf(stderr, "with the kept decisions: %d pairs accepted, %d rejected\n", accepted, rejected);
  }
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  const double confident = store.get(compare::keys::match_confident);
  if (args.json) {
    // A JSON line each: the pairs, the data, then what each side has alone.
    for (const compare::KeptPair& p : now.pairs) {
      const compare::FunctionMatch& m = p.match;
      std::fprintf(out, "{\"t\":\"pair\",\"a\":%s,\"b\":%s,\"a_name\":%s,\"b_name\":%s,\"by\":%s,\"similarity\":%.4f,\"confidence\":%.4f,\"confident\":%s,\"state\":%s}\n",
                   json_string(m.a.str()).c_str(), json_string(m.b.str()).c_str(), json_string(name_at(*a->model, m.a)).c_str(),
                   json_string(name_at(*b->model, m.b)).c_str(), json_string(compare::matcher_id(m.by)).c_str(), m.similarity, m.confidence,
                   m.confidence >= confident ? "true" : "false", json_string(compare::pair_state_id(p.state)).c_str());
    }
    for (const compare::DataMatch& d : matched->data) {
      std::fprintf(out, "{\"t\":\"data\",\"a\":%s,\"b\":%s}\n", json_string(d.a.str()).c_str(), json_string(d.b.str()).c_str());
    }
    for (const program::Address at : matched->only_a) {
      std::fprintf(out, "{\"t\":\"only_a\",\"a\":%s,\"a_name\":%s}\n", json_string(at.str()).c_str(), json_string(name_at(*a->model, at)).c_str());
    }
    for (const program::Address at : matched->only_b) {
      std::fprintf(out, "{\"t\":\"only_b\",\"b\":%s,\"b_name\":%s}\n", json_string(at.str()).c_str(), json_string(name_at(*b->model, at)).c_str());
    }
  } else {
    std::fprintf(out, "%zu pairs, %zu data, %zu functions only in the first, %zu only in the second\n", matched->functions.size(), matched->data.size(),
                 matched->only_a.size(), matched->only_b.size());
    for (int i = 0; i < compare::kMatchers; ++i) {
      if (matched->found[static_cast<std::size_t>(i)] != 0) {
        std::fprintf(out, "  %s: %d\n", std::string(compare::matcher_id(static_cast<compare::Matcher>(i))).c_str(), matched->found[static_cast<std::size_t>(i)]);
      }
    }
    for (const compare::KeptPair& p : now.pairs) {
      const compare::FunctionMatch& m = p.match;
      std::fprintf(out, "%s %s  %s %s  %s %.2f %.2f%s%s\n", m.a.str().c_str(), name_at(*a->model, m.a).c_str(), m.b.str().c_str(), name_at(*b->model, m.b).c_str(),
                   std::string(compare::matcher_id(m.by)).c_str(), m.similarity, m.confidence, m.confidence >= confident ? "" : " (not confident)",
                   p.state == compare::PairState::Found ? "" : p.state == compare::PairState::Accepted ? " (accepted)" : " (rejected)");
    }
  }
  if (out != stdout) std::fclose(out);
  if (!args.bindiff.empty()) {
#ifdef GERYON_HAVE_BINDIFF_RESULTS
    if (auto r = bindiff::write_bindiff(args.bindiff, *a->model, *b->model, now.matched()); !r) return report(r.error());
    std::fprintf(stderr, "%zu pairs written to %s\n", now.matched().size(), args.bindiff.c_str());
#else
    return report(Error{Errc::Unsupported, "this geryon-cli was built without Qt's SQL module: no .BinDiff files"});
#endif
  }
  if (!args.port.empty()) {
    // The confident pairs and the accepted ones, never a rejected one.
    std::vector<compare::FunctionMatch> pairs;
    const bool confident_only = !args.port_all && store.get(compare::keys::port_confident_only);
    for (const compare::KeptPair& p : now.pairs) {
      if (p.state == compare::PairState::Rejected) continue;
      if (!confident_only || p.state == compare::PairState::Accepted || p.match.confidence >= confident) pairs.push_back(p.match);
    }
    // The variables want both sides decompiled.
    std::unique_ptr<decomp::DecompilerPool> pool_a, pool_b;
    compare::PortDecompile decompile;
    const decomp::Ids ids(*install.selected->profile);
    if (port.variables != compare::PortOptions::Variables::None) {
      auto opened_a = open_decompiler(store, *install.selected, *a->model);
      if (!opened_a) return report(opened_a.error());
      auto opened_b = open_decompiler(store, *install.selected, *b->model);
      if (!opened_b) return report(opened_b.error());
      pool_a = std::move(*opened_a);
      pool_b = std::move(*opened_b);
      decompile = [&](const listing::ListingModel& m, const program::Function& f) -> Result<std::shared_ptr<const decomp::DecodedFunction>> {
        const bool side_a = &m == a->model.get();
        auto decoded = decompile_function(side_a ? *pool_a : *pool_b, side_a ? *a->program : *b->program, f, ids);
        if (!decoded) return std::unexpected(decoded.error());
        return std::make_shared<const decomp::DecodedFunction>(std::move(*decoded));
      };
    }
    auto ported = compare::port(*a->model, *b->model, pairs, matched->data, b->program->name(), port, decompile);
    if (!ported) return report(ported.error());
    std::FILE* file = std::fopen(args.port.c_str(), "w");
    if (file == nullptr) return report(Error{Errc::Io, "can't write " + args.port});
    const std::string text = changeset::to_json(ported->changes, true);
    std::fwrite(text.data(), 1, text.size(), file);
    std::fputc('\n', file);
    std::fclose(file);
    for (const std::string& line : ported->skipped) std::fprintf(stderr, "left out %s\n", line.c_str());
    std::fprintf(stderr, "%zu items from %zu pairs written to %s\n", ported->changes.items.size(), pairs.size(), args.port.c_str());
  }
  if (args.triage) {
    if (!options.similarity) std::fprintf(stderr, "--no-similarity: every pair counts as changed\n");
    std::vector<compare::FunctionMatch> changed;
    for (const compare::KeptPair& p : now.pairs) {
      if (p.state != compare::PairState::Rejected && p.match.similarity < 1.0) changed.push_back(p.match);
    }
    std::unique_ptr<decomp::DecompilerPool> pool_a, pool_b;
    auto opened_a = open_decompiler(store, *install.selected, *a->model);
    auto opened_b = open_decompiler(store, *install.selected, *b->model);
    if (opened_a && opened_b) {
      pool_a = std::move(*opened_a);
      pool_b = std::move(*opened_b);
    } else {
      std::fprintf(stderr, "the pairs go without their C: %s\n", (opened_a ? opened_b.error() : opened_a.error()).message.c_str());
    }
    const decomp::Ids ids(*install.selected->profile);
    const TriageDecompile decompile = [&](const listing::ListingModel& m, const program::Function& f) -> Result<std::shared_ptr<const decomp::DecodedFunction>> {
      const bool side_a = &m == a->model.get();
      decomp::DecompilerPool* pool = side_a ? pool_a.get() : pool_b.get();
      if (pool == nullptr) return fail(Errc::Unsupported, "no decompiler");
      auto decoded = decompile_function(*pool, side_a ? *a->program : *b->program, f, ids);
      if (!decoded) return std::unexpected(decoded.error());
      return std::make_shared<const decomp::DecodedFunction>(std::move(*decoded));
    };
    TriageArgs t;
    t.project = std::filesystem::path(args.target).extension() == ".gpr" ? args.target : std::string();
    t.program = args.a;
    t.other_program = key_b ? key_b->id : args.b;
    t.profile = args.triage_profile;
    t.profiles_file = args.profiles_file;
    t.yes = args.yes;
    t.json = args.json;
    t.max_tokens = args.max_tokens;
    t.max_cost = args.max_cost;
    t.concurrency = args.concurrency;
    return run_triage(store, t, *a->model, *b->model, changed, decompile);
  }
  return 0;
}

}  // namespace geryon::cli
