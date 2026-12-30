// Program Diff's and the program match's scripting: p.diff(other),
// where two programs differ kind by kind as Ghidra's Program Diff finds it, and its apply, a
// diff_apply item through the program's view as every write goes; p.match(other), the functions
// of two programs paired by the matchers.

#include <array>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "view.hh"
#include "geryon/compare/compare_settings.hh"
#include "geryon/compare/match_store.hh"
#include "geryon/compare/port.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/compare/program_match.hh"
#include "geryon/diff/program_diff.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::script::detail {

namespace {

/// What p.diff(other) found, as the programs were then.
struct PyProgramDiff {
  PyProgram a, b;
  std::string align;
  std::shared_ptr<const diff::ProgramDiff> found;
};

/// apply()'s settings and their choices, as the diff_apply op takes them.
constexpr std::array<std::pair<std::string_view, std::string_view>, 15> kSettings = {{
    {"program_context", "ignore, replace"},
    {"bytes", "ignore, replace"},
    {"code_units", "ignore, replace"},
    {"references", "ignore, replace"},
    {"plate_comments", "ignore, replace, merge"},
    {"pre_comments", "ignore, replace, merge"},
    {"eol_comments", "ignore, replace, merge"},
    {"repeatable_comments", "ignore, replace, merge"},
    {"post_comments", "ignore, replace, merge"},
    {"labels", "ignore, replace, merge, merge_primary"},
    {"bookmarks", "ignore, replace"},
    {"properties", "ignore, replace"},
    {"functions", "ignore, replace"},
    {"function_tags", "ignore, replace, merge"},
    {"source_map", "ignore, replace"},
}};

[[nodiscard]] diff::DiffAlign align_of(const std::string& align) {
  if (align == "same") return diff::DiffAlign::Same;
  if (align == "image_base") return diff::DiffAlign::ImageBase;
  if (align == "blocks") return diff::DiffAlign::Blocks;
  throw nb::value_error("align is \"same\", \"image_base\" or \"blocks\"");
}

[[nodiscard]] diff::DiffKind kind_of(const std::string& name) {
  const auto kind = diff::diff_kind_named(name);
  if (!kind) {
    std::string all;
    for (int i = 0; i < diff::kDiffKinds; ++i) all += std::string(i == 0 ? "" : ", ") + std::string(diff::diff_kind_id(static_cast<diff::DiffKind>(i)));
    throw nb::value_error(("no kind of difference \"" + name + "\": " + all).c_str());
  }
  return *kind;
}

/// The other program's name for an item's `from`, as Host::model_of reads it.
[[nodiscard]] std::string from_name(const PyProgram& a, const PyProgram& b) {
  if (a.view->project == b.view->project || b.view->project == nullptr) return b.view->path;
  return b.view->project->marker.string() + "::" + b.view->path;
}
[[nodiscard]] std::string from_name(const PyProgramDiff& d) { return from_name(d.a, d.b); }

[[nodiscard]] PyAddressSet set_of(const PyProgramDiff& d, const program::AddressSet& set) { return PyAddressSet{d.a.view, set}; }

/// What p.match(other) found, as the programs were then, with the user's decisions on its pairs.
struct PyMatches {
  PyProgram a, b;
  double confident = 0.8;
  std::shared_ptr<const compare::ProgramMatch> found;
  std::shared_ptr<compare::KeptMatches> kept;  ///< every pair with its state, the rejected too
  std::filesystem::path sidecar;               ///< a's project's; empty where it's in none
};
struct PyMatchPair {
  PyProgram a, b;
  compare::FunctionMatch match;
  double confident = 0.8;
  compare::PairState state = compare::PairState::Found;
};

/// A program's key and what it is now, for kept matches: of a project a script opened alone.
struct Keyed {
  std::string id, name, state;
  std::filesystem::path sidecar;
};
[[nodiscard]] std::optional<Keyed> key_of(const PyProgram& p, const PyProgram& first) {
  if (!p.view->project || p.view->project->closed() || !first.view->project || first.view->project->closed()) return std::nullopt;
  const project::Project& project = *p.view->project->project;
  const auto file = project.real_file(p.view->path);
  if (!file) return std::nullopt;
  Keyed out;
  out.id = compare::program_key(project.locator().marker(), file->item.file_id.value_or(file->path), first.view->project->project->locator().marker());
  out.name = file->path;
  out.state = "version " + std::to_string(file->item.version);
  out.sidecar = project.locator().sidecar();
  return out;
}

[[nodiscard]] PyMatchPair pair_of(const PyMatches& x, const compare::KeptPair& p) { return {x.a, x.b, p.match, x.confident, p.state}; }

/// Sets a pair's state in what's kept, adding it where it isn't there.
void decide(PyMatches& x, const compare::FunctionMatch& match, compare::PairState state) {
  for (compare::KeptPair& p : x.kept->pairs) {
    if (p.match.a == match.a && p.match.b == match.b) {
      p.state = state;
      return;
    }
  }
  x.kept->pairs.push_back({match, state});
}

[[nodiscard]] PyFunction function_of(const PyProgram& p, program::Address entry) {
  const program::Function* f = p.view->live().function_at(entry);
  if (f == nullptr || f->symbol == nullptr) raise_error("NotFound", "no function at " + entry.str() + " now");
  return PyFunction{p.view, f->symbol->id};
}

}  // namespace

void bind_program_diff(nb::module_& m, nb::class_<PyProgram>& program) {
  nb::class_<PyMatchPair>(m, "MatchPair", "Two functions the program match paired.")
      .def_prop_ro("a", [](const PyMatchPair& p) { return function_of(p.a, p.match.a); }, "The function of the program ``match`` was called on.")
      .def_prop_ro("b", [](const PyMatchPair& p) { return function_of(p.b, p.match.b); }, "Its partner in the other program.")
      .def_prop_ro("by", [](const PyMatchPair& p) { return std::string(compare::matcher_id(p.match.by)); },
                   "The matcher that paired them: ``\"exact_bytes\"``, ``\"exact_instructions\"``, ``\"names\"``,\n``\"references\"``, ``\"calls\"`` or ``\"structure\"``.")
      .def_prop_ro("similarity", [](const PyMatchPair& p) { return p.match.similarity; }, "Matched instructions over both functions', 0 to 1 (the instruction correlation).")
      .def_prop_ro("confidence", [](const PyMatchPair& p) { return p.match.confidence; }, "How sure the matcher is, 0 to 1.")
      .def_prop_ro("confident", [](const PyMatchPair& p) { return p.match.confidence >= p.confident; }, "Whether the confidence reaches the ``match.confident`` setting.")
      .def_prop_ro("state", [](const PyMatchPair& p) { return std::string(compare::pair_state_id(p.state)); },
                   "``\"found\"``, or the user's decision: ``\"accepted\"`` (taken first whenever the programs are\nmatched again) or ``\"rejected\"`` (never made).")
      .def(
          "compare", [](const PyMatchPair& p) { return function_compare(function_of(p.a, p.match.a), function_of(p.b, p.match.b), false, false, false, true, 2); },
          "The two functions compared, as ``a.compare(b)`` compares them: a :class:`FunctionComparison`.")
      .def("__repr__", [](const PyMatchPair& p) {
        return "<MatchPair " + p.match.a.str() + " / " + p.match.b.str() + " by " + std::string(compare::matcher_id(p.match.by)) + ">";
      });
  nb::class_<PyMatches>(m, "Matches",
                        "The functions of two programs paired by the program match's matchers, each after\n"
                        "the ones before it: identical bytes, identical masked instructions, names, the strings and\n"
                        "imports referred to, calls, and shape. ``p.match(other)`` makes one; what it found is as\n"
                        "the programs were then.\n\n"
                        "    >>> m = new.match(old)\n"
                        "    >>> changed = [x for x in m.pairs if x.similarity < 1]")
      .def_prop_ro("a", [](const PyMatches& x) { return x.a; }, "The program ``match`` was called on.")
      .def_prop_ro("b", [](const PyMatches& x) { return x.b; }, "The other program.")
      .def_prop_ro(
          "pairs",
          [](const PyMatches& x) {
            std::vector<PyMatchPair> out;
            for (const compare::KeptPair& p : x.kept->pairs) {
              if (p.state != compare::PairState::Rejected) out.push_back(pair_of(x, p));
            }
            return out;
          },
          "The matched functions, by a's entry.")
      .def_prop_ro(
          "rejected",
          [](const PyMatches& x) {
            std::vector<PyMatchPair> out;
            for (const compare::KeptPair& p : x.kept->pairs) {
              if (p.state == compare::PairState::Rejected) out.push_back(pair_of(x, p));
            }
            return out;
          },
          "The pairs rejected, which no matcher makes while the decision is kept.")
      .def(
          "accept", [](PyMatches& x, const PyMatchPair& p) { decide(x, p.match, compare::PairState::Accepted); }, nb::arg("pair"),
          "Accepts a pair: kept (``keep()``), it's taken first whenever the programs are matched again.")
      .def(
          "reject", [](PyMatches& x, const PyMatchPair& p) { decide(x, p.match, compare::PairState::Rejected); }, nb::arg("pair"),
          "Rejects a pair: it leaves ``pairs``, and kept, no matcher makes it again.")
      .def(
          "add",
          [](PyMatches& x, const PyFunction& fa, const PyFunction& fb) {
            if (fa.view != x.a.view || fb.view != x.b.view) throw nb::value_error("add takes a function of a, then one of b");
            const program::Function* ga = x.a.view->live().functions().find(fa.id);
            const program::Function* gb = x.b.view->live().functions().find(fb.id);
            if (ga == nullptr || gb == nullptr) raise_error("NotFound", "the function is gone");
            std::erase_if(x.kept->pairs, [&](const compare::KeptPair& p) { return p.state != compare::PairState::Rejected && (p.match.a == ga->entry || p.match.b == gb->entry); });
            compare::FunctionMatch made;
            made.a = ga->entry;
            made.b = gb->entry;
            made.by = compare::Matcher::Manual;
            made.confidence = 1;
            x.kept->pairs.push_back({made, compare::PairState::Accepted});
            std::ranges::stable_sort(x.kept->pairs, {}, [](const compare::KeptPair& p) { return p.match.a; });
            return PyMatchPair{x.a, x.b, made, x.confident, compare::PairState::Accepted};
          },
          nb::arg("a"), nb::arg("b"),
          "Pairs two functions by hand, a's and b's, in place of any pair either was in: accepted.\n"
          "Gives the :class:`MatchPair`.")
      .def(
          "keep",
          [](const PyMatches& x) {
            const auto ka = key_of(x.a, x.a);
            const auto kb = key_of(x.b, x.a);
            if (!ka || !kb) raise_error("Unsupported", "kept matches need both programs opened from projects (gy.open_project), the first one's to keep them");
            compare::KeptMatches kept = *x.kept;
            kept.a_id = ka->id;
            kept.b_id = kb->id;
            kept.a_name = ka->name;
            kept.b_name = kb->name;
            kept.a_state = ka->state;
            kept.b_state = kb->state;
            kept.created = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            if (auto r = compare::keep_matches(ka->sidecar, kept); !r) raise(r.error());
          },
          "Keeps the matches and their decisions in a's project, keyed by both programs: ``match`` takes\n"
          "the decisions from there the next time.")
      .def_prop_ro(
          "data",
          [](const PyMatches& x) {
            nb::list out;
            for (const compare::DataMatch& d : x.found->data) out.append(nb::make_tuple(PyAddress{x.a.view, d.a}, PyAddress{x.b.view, d.b}));
            return out;
          },
          "The data matched instructions refer to alike: ``(a's address, b's address)``.")
      .def_prop_ro(
          "only_a",
          [](const PyMatches& x) {
            std::vector<PyFunction> out;
            for (const program::Address at : x.found->only_a) out.push_back(function_of(x.a, at));
            return out;
          },
          "The functions of ``a`` left unmatched.")
      .def_prop_ro(
          "only_b",
          [](const PyMatches& x) {
            std::vector<PyFunction> out;
            for (const program::Address at : x.found->only_b) out.push_back(function_of(x.b, at));
            return out;
          },
          "The functions of ``b`` left unmatched.")
      .def_prop_ro(
          "found",
          [](const PyMatches& x) {
            nb::dict out;
            for (int i = 0; i < compare::kMatchers; ++i) out[nb::str(std::string(compare::matcher_id(static_cast<compare::Matcher>(i))).c_str())] = x.found->found[static_cast<std::size_t>(i)];
            return out;
          },
          "How many pairs each matcher found.")
      .def(
          "port",
          [](const PyMatches& x, const std::optional<std::vector<PyMatchPair>>& pairs, std::optional<bool> names, std::optional<std::string> signature,
             std::optional<std::vector<std::string>> comments, std::optional<bool> keep_comments, std::optional<bool> labels, std::optional<bool> tags,
             std::optional<bool> data_labels, std::optional<bool> data_types, std::optional<std::string> variables) {
            const settings::Store* store = unwrap(x.a.view->settings_store());
            compare::PortOptions options = compare::port_options(*store);
            if (names) options.names = *names;
            if (signature) {
              if (*signature == "none") {
                options.signature = compare::PortOptions::Signature::None;
              } else if (*signature == "skeleton") {
                options.signature = compare::PortOptions::Signature::Skeleton;
              } else if (*signature == "full") {
                options.signature = compare::PortOptions::Signature::Full;
              } else {
                throw nb::value_error("signature is \"none\", \"skeleton\" or \"full\"");
              }
            }
            if (comments) {
              options.comments.clear();
              for (const std::string& kind : *comments) {
                const int k = compare::comment_kind_named(kind);
                if (k < 0) throw nb::value_error(("no comment kind \"" + kind + "\": eol, pre, post, plate, repeatable").c_str());
                options.comments.push_back(k);
              }
            }
            if (keep_comments) options.keep_comments = *keep_comments;
            if (labels) options.labels = *labels;
            if (tags) options.tags = *tags;
            if (data_labels) options.data_labels = *data_labels;
            if (data_types) options.data_types = *data_types;
            if (variables) {
              if (*variables == "none") {
                options.variables = compare::PortOptions::Variables::None;
              } else if (*variables == "skeleton") {
                options.variables = compare::PortOptions::Variables::Skeleton;
              } else if (*variables == "full") {
                options.variables = compare::PortOptions::Variables::Full;
              } else {
                throw nb::value_error("variables is \"none\", \"skeleton\" or \"full\"");
              }
            }
            std::vector<compare::FunctionMatch> chosen;
            if (pairs) {
              for (const PyMatchPair& p : *pairs) chosen.push_back(p.match);
            } else {
              // The confident and the accepted, never the rejected.
              const bool confident_only = store->get(compare::keys::port_confident_only);
              for (const compare::KeptPair& p : x.kept->pairs) {
                if (p.state == compare::PairState::Rejected) continue;
                if (!confident_only || p.state == compare::PairState::Accepted || p.match.confidence >= x.confident) chosen.push_back(p.match);
              }
            }
            // Each side's function decompiled as f.decompile() decompiles it, through its own view.
            const compare::PortDecompile decompile = [&](const listing::ListingModel& model, const program::Function& f) -> Result<std::shared_ptr<const decomp::DecodedFunction>> {
              const PyProgram& side = &model == &x.a.view->live() ? x.a : x.b;
              if (f.symbol == nullptr) return fail(Errc::NotFound, "a function without a symbol");
              try {
                return decoded_function(PyFunction{side.view, f.symbol->id});
              } catch (const nb::python_error& e) {
                return fail(Errc::Unsupported, e.what());
              }
            };
            auto ported = compare::port(x.a.view->live(), x.b.view->live(), chosen, x.found->data, from_name(x.a, x.b), options, decompile);
            if (!ported) raise(ported.error());
            for (const std::string& line : ported->skipped) {
              if (PyErr_WarnEx(PyExc_UserWarning, ("Port left out " + line).c_str(), 1) != 0) throw nb::python_error();
            }
            return make_changeset(x.a.view, std::move(ported->changes));
          },
          nb::arg("pairs") = nb::none(), nb::kw_only(), nb::arg("names") = nb::none(), nb::arg("signature") = nb::none(), nb::arg("comments") = nb::none(),
          nb::arg("keep_comments") = nb::none(), nb::arg("labels") = nb::none(), nb::arg("tags") = nb::none(), nb::arg("data_labels") = nb::none(),
          nb::arg("data_types") = nb::none(), nb::arg("variables") = nb::none(),
          "What ``b``'s side of the pairs carries into ``a``: a :class:`ChangeSet` of each\n"
          "function's name, its signature (``\"none\"``, ``\"skeleton\"`` or ``\"full\"``), the comments\n"
          "and labels at its matched instructions, its tags, the variables Pinning matches between the\n"
          "two decompiles (``variables``: ``\"none\"``, ``\"skeleton\"`` or ``\"full\"``; each pair\n"
          "decompiled, a pair whose decompile fails left out with a warning), and the matched data's\n"
          "labels and types.\n"
          "``pairs`` are the ones to take, else the confident and the accepted ones (every one not\n"
          "rejected where ``port.confident_only`` is off); each keyword left out is its\n"
          "``port.<name>`` setting.\n"
          "Nothing is written until the ChangeSet is applied.\n\n"
          "    >>> m = new.match(old)\n"
          "    >>> m.port(signature=\"full\", comments=[\"plate\", \"eol\"]).apply()")
      .def(
          "triage",
          [](const PyMatches& x, const std::optional<std::vector<PyMatchPair>>& pairs, const std::string& profile, std::int64_t max_tokens, double max_cost) {
            // The pairs given, else those that changed (similarity under 1), none rejected.
            std::vector<std::pair<program::Address, program::Address>> chosen;
            if (pairs) {
              for (const PyMatchPair& p : *pairs) chosen.emplace_back(p.match.a, p.match.b);
            } else {
              for (const compare::KeptPair& p : x.kept->pairs) {
                if (p.state != compare::PairState::Rejected && p.match.similarity < 1.0) chosen.emplace_back(p.match.a, p.match.b);
              }
            }
            nb::list out;
            for (const TriageResult& r : triage_pairs(x.a, x.b, chosen, profile, max_tokens, max_cost)) {
              nb::dict one;
              compare::FunctionMatch triaged;
              triaged.a = r.a;
              triaged.b = r.b;
              for (const compare::KeptPair& p : x.kept->pairs) {
                if (p.match.a == r.a && p.match.b == r.b) triaged = p.match;
              }
              one["pair"] = PyMatchPair{x.a, x.b, triaged, x.confident};
              if (r.failed) {
                one["error"] = r.error;
              } else {
                one["kind"] = r.kind;
                one["interest"] = r.interest;
                one["line"] = r.line;
                one["confidence"] = r.confidence;
              }
              out.append(std::move(one));
            }
            return out;
          },
          nb::arg("pairs") = nb::none(), nb::kw_only(), nb::arg("profile") = "", nb::arg("max_tokens") = 0, nb::arg("max_cost") = 0.0,
          "Triage the Changes: the pairs (else those that changed, none rejected) through\n"
          "the AI, one at a time, on ``profile`` (``ai.batch.profile`` if empty): a dict each, its\n"
          "``pair``, and its ``kind`` (``\"cosmetic\"``, ``\"refactor\"``, ``\"behavior\"`` or\n"
          "``\"security\"``), ``interest`` (0 to 3), ``line`` and ``confidence``, or its ``error``.\n"
          "Kept as a batch in a's project where it's in one; stops at ``max_tokens`` or\n"
          "``max_cost`` (0: no limit). Raises gy.AIDisabled where the AI is off for scripts.")
      .def("__len__", [](const PyMatches& x) {
        std::size_t n = 0;
        for (const compare::KeptPair& p : x.kept->pairs) n += p.state == compare::PairState::Rejected ? 0 : 1;
        return n;
      })
      .def("__repr__", [](const PyMatches& x) {
        std::size_t n = 0;
        for (const compare::KeptPair& p : x.kept->pairs) n += p.state == compare::PairState::Rejected ? 0 : 1;
        return "<Matches " + x.a.view->path + " / " + x.b.view->path + ": " + std::to_string(n) + " pairs, " +
               std::to_string(x.found->only_a.size()) + " and " + std::to_string(x.found->only_b.size()) + " alone>";
      });

  program.def(
      "match",
      [](const PyProgram& a, const PyProgram& b, const std::optional<std::vector<std::string>>& matchers, std::optional<int> min_function_size, bool similarity,
         bool kept) {
        const settings::Store* store = unwrap(a.view->settings_store());
        compare::MatchOptions options = compare::match_options(*store);
        if (matchers) {
          options.enabled.fill(false);
          for (const std::string& id : *matchers) {
            const auto mm = compare::matcher_named(id);
            if (!mm || *mm >= compare::Matcher::Manual) {
              throw nb::value_error(("no matcher \"" + id + "\": exact_bytes, exact_instructions, names, references, calls, structure").c_str());
            }
            options.enabled[static_cast<std::size_t>(*mm)] = true;
          }
        }
        if (min_function_size) options.min_function_size = *min_function_size;
        options.similarity = similarity;
        // The decisions kept for the two programs, where a's project has some.
        std::optional<compare::KeptMatches> before;
        if (kept) {
          const auto ka = key_of(a, a);
          const auto kb = key_of(b, a);
          if (ka && kb) {
            auto read = compare::read_matches(ka->sidecar, ka->id, kb->id, a.view->live().program(), b.view->live().program());
            if (read) {
              before = std::move(*read);
              options = before->decided(options);
            } else if (read.error().code != Errc::NotFound) {
              raise(read.error());
            }
          }
        }
        auto found = compare::match_programs(a.view->live(), b.view->live(), options);
        if (!found) raise(found.error());
        auto now = std::make_shared<compare::KeptMatches>(before ? before->rematched(*found) : compare::kept_from(*found, "", ""));
        return PyMatches{a, b, store->get(compare::keys::match_confident), std::make_shared<const compare::ProgramMatch>(std::move(*found)), std::move(now), {}};
      },
      nb::arg("other"), nb::kw_only(), nb::arg("matchers") = nb::none(), nb::arg("min_function_size") = nb::none(), nb::arg("similarity") = true,
      nb::arg("kept") = true,
      "This program's functions paired with ``other``'s by the program match: a\n"
      ":class:`Matches`. ``matchers`` runs just those (``\"exact_bytes\"``, ``\"names\"`` …), else the\n"
      "ones the ``match.<matcher>`` settings turn on; ``min_function_size`` is the exact matchers'\n"
      "smallest function; ``similarity=False`` skips working out each pair's similarity. The\n"
      "decisions kept for the two programs (``Matches.keep()``) are taken, unless ``kept=False``:\n"
      "the accepted pairs first and the rejected never.\n\n"
      "    >>> m = new.match(old, matchers=[\"exact_bytes\", \"names\", \"calls\"])");

  nb::class_<PyProgramDiff>(m, "ProgramDiff",
                            "Where two programs differ, kind by kind, as Ghidra's Program Diff finds it, in the\n"
                            "first program's addresses. ``p.diff(other)`` makes one; what it found is as the programs\n"
                            "were then.\n\n"
                            "    >>> d = new.diff(old)\n"
                            "    >>> d[\"functions\"], d[\"bytes\"].count")
      .def_prop_ro("a", [](const PyProgramDiff& d) { return d.a; }, "The program ``diff`` was called on: what ``apply`` writes into.")
      .def_prop_ro("b", [](const PyProgramDiff& d) { return d.b; }, "The other program.")
      .def_prop_ro("align", [](const PyProgramDiff& d) { return d.align; }, "How b's addresses met a's: ``\"same\"``, ``\"image_base\"`` or ``\"blocks\"``.")
      .def_prop_ro(
          "kinds",
          [](const PyProgramDiff& d) {
            std::vector<std::string> out;
            for (int i = 0; i < diff::kDiffKinds; ++i) {
              if (d.found->found[static_cast<std::size_t>(i)]) out.emplace_back(diff::diff_kind_id(static_cast<diff::DiffKind>(i)));
            }
            return out;
          },
          "The kinds looked for, in ProgramDiffFilter's order: ``\"program_context\"``, ``\"bytes\"``,\n"
          "``\"code_units\"``, ``\"eol_comments\"``, ``\"pre_comments\"``, ``\"post_comments\"``,\n"
          "``\"plate_comments\"``, ``\"repeatable_comments\"``, ``\"references\"``, ``\"equates\"``,\n"
          "``\"labels\"``, ``\"functions\"``, ``\"bookmarks\"``, ``\"properties\"``, ``\"function_tags\"``,\n"
          "``\"source_map\"``.")
      .def("__getitem__", [](const PyProgramDiff& d, const std::string& kind) { return set_of(d, d.found->of(kind_of(kind))); }, nb::arg("kind"),
           "The addresses where the programs differ in one kind, as an :class:`AddressSet`.")
      .def_prop_ro("all", [](const PyProgramDiff& d) { return set_of(d, d.found->all()); }, "Every kind's differences together.")
      .def_prop_ro("in_common", [](const PyProgramDiff& d) { return set_of(d, d.found->in_common); }, "The memory both programs have.")
      .def_prop_ro("only_a", [](const PyProgramDiff& d) { return set_of(d, d.found->only_a); }, "The memory only ``a`` has.")
      .def_prop_ro("only_b", [](const PyProgramDiff& d) { return set_of(d, d.found->only_b); }, "The memory only ``b`` has, as a's addresses.")
      .def_prop_ro("warning", [](const PyProgramDiff& d) { return d.found->warning; }, "What ProgramDiff warns of, as where the context registers differ; empty if nothing.")
      .def("__bool__", [](const PyProgramDiff& d) { return !d.found->all().empty(); }, "Whether the programs differ anywhere.")
      .def(
          "apply",
          [](const PyProgramDiff& d, nb::handle within, const nb::kwargs& settings) {
            changeset::Value::Object fields{{"from", text_field(from_name(d))}};
            if (d.align != "same") fields.emplace_back("align", text_field(d.align));
            if (const auto set = addresses_within(d.a.view, within)) {
              changeset::Value::List ranges;
              for (const program::AddressSet::Range& r : set->ranges()) {
                ranges.push_back(changeset::Value::object({{"address", address_field(r.first)}, {"end", address_field(r.last)}}));
              }
              fields.emplace_back("within", changeset::Value::list(std::move(ranges)));
            }
            for (const auto& [key, value] : settings) {
              const std::string name = nb::cast<std::string>(key);
              const auto known = std::ranges::find_if(kSettings, [&](const auto& s) { return s.first == name; });
              if (known == kSettings.end()) throw nb::type_error(("apply() has no setting " + name).c_str());
              fields.emplace_back(name, text_field(nb::cast<std::string>(value)));
            }
            const changeset::Value made = write(d.a.view, "diff_apply", std::move(fields));
            return made.as_text() != nullptr ? *made.as_text() : std::string();
          },
          nb::arg("within") = nb::none(), nb::arg("settings"),
          nb::sig("def apply(self, within: AddressSet | AddressRange | Function | MemoryBlock | tuple | None = None, *, program_context: str = 'replace', "
                  "bytes: str = 'replace', code_units: str = 'replace', references: str = 'replace', plate_comments: str = 'merge', pre_comments: str = 'merge', "
                  "eol_comments: str = 'merge', repeatable_comments: str = 'merge', post_comments: str = 'merge', labels: str = 'merge_primary', "
                  "bookmarks: str = 'replace', properties: str = 'replace', functions: str = 'replace', function_tags: str = 'merge', "
                  "source_map: str = 'ignore') -> str"),
          "Takes ``b``'s into ``a`` where they differ, as Ghidra's Diff Apply does\n"
          "(ProgramMergeManager.merge): within ``within`` (a's addresses; all the memory both have by\n"
          "default), each kind as its setting says, ``\"ignore\"``, ``\"replace\"`` or ``\"merge\"``\n"
          "(``labels`` also ``\"merge_primary\"``, which sets the primary label as b has it). The\n"
          "defaults are Ghidra's Apply Settings. The differences are found again as the programs are\n"
          "now. One write, as the run's others are, inside ``gy.dry_run()`` too; gives Ghidra's\n"
          "messages, empty if none. ``b``'s program must be open, in the application or in the script.\n\n"
          "    >>> new.diff(old).apply(old_fn.body, labels=\"replace\", eol_comments=\"replace\")")
      .def("__repr__", [](const PyProgramDiff& d) {
        int kinds = 0;
        for (int i = 0; i < diff::kDiffKinds; ++i) kinds += d.found->of(static_cast<diff::DiffKind>(i)).empty() ? 0 : 1;
        return "<ProgramDiff " + d.a.view->path + " / " + d.b.view->path + ": " + std::to_string(d.found->all().count()) + " addresses differ in " +
               std::to_string(kinds) + (kinds == 1 ? " kind>" : " kinds>");
      });

  program.def(
      "diff",
      [](const PyProgram& a, const PyProgram& b, const std::optional<std::vector<std::string>>& kinds, const std::string& align, nb::handle within) {
        diff::ProgramDiffOptions options;
        options.align = align_of(align);
        if (kinds) {
          for (const std::string& k : *kinds) options.kinds.push_back(kind_of(k));
        }
        options.within = addresses_within(a.view, within);
        auto found = diff::diff_programs(a.view->live(), b.view->live(), options);
        if (!found) raise(found.error());
        return PyProgramDiff{a, b, align, std::make_shared<const diff::ProgramDiff>(std::move(*found))};
      },
      nb::arg("other"), nb::kw_only(), nb::arg("kinds") = nb::none(), nb::arg("align") = "same", nb::arg("within") = nb::none(),
      "Where this program and ``other`` differ, kind by kind, as Ghidra's Program Diff finds it:\n"
      "a :class:`ProgramDiff`. ``kinds`` limits it to some (``\"bytes\"``, ``\"labels\"`` …,\n"
      "as :attr:`ProgramDiff.kinds` names them); ``align`` meets the other's addresses with this\n"
      "one's by the same addresses (Ghidra's), by the image bases (``\"image_base\"``) or by memory\n"
      "blocks matched by name and file offset (``\"blocks\"``); ``within`` looks only at some of this\n"
      "program's addresses. Raises ValueError where the programs' address spaces don't agree.\n\n"
      "    >>> d = new.diff(old, kinds=[\"functions\", \"labels\"])");
}

}  // namespace geryon::script::detail
