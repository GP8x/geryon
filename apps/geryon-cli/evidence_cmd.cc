// `geryon-cli evidence`: the evidence view's search on types of a program, for
// tools/oracle/types/evidence-check.py and for looking at what the view would show. Each type's
// functions (Ghidra's Find Uses set), then each function's accesses, then what they say read
// against the type as it is: suggested fields and conflicts. The program must be a copy: it's
// opened for writing (nothing is written).

#include "evidence_cmd.hh"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>

#include <nlohmann/json.hpp>

#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/evidence.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/project/filesystem.hh"
#include "geryon/project/project.hh"

namespace geryon::cli {

namespace {

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

const char* kind_name(edit::TypeAccess::Kind k) {
  switch (k) {
    case edit::TypeAccess::Kind::Read: return "read";
    case edit::TypeAccess::Kind::Write: return "write";
    case edit::TypeAccess::Kind::Reference: return "ref";
    case edit::TypeAccess::Kind::Compare: return "compare";
    case edit::TypeAccess::Kind::Assign: return "assign";
    case edit::TypeAccess::Kind::Case: return "case";
  }
  return "?";
}

const char* reason_name(edit::EvidenceReason r) {
  switch (r) {
    case edit::EvidenceReason::Signature: return "signature";
    case edit::EvidenceReason::Variable: return "variable";
    case edit::EvidenceReason::Data: return "data";
    case edit::EvidenceReason::Caller: return "caller";
    case edit::EvidenceReason::ExternalCaller: return "external-caller";
    case edit::EvidenceReason::Callee: return "callee";
  }
  return "?";
}

void line(std::FILE* out, const nlohmann::json& j) { std::fprintf(out, "%s\n", j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str()); }

}  // namespace

int run_evidence(const settings::Store& store, const EvidenceArgs& args) {
  auto locator = project::Locator::from_path(args.project);
  if (!locator) return report(locator.error());
  auto project = project::Project::open_for_write(*locator);
  if (!project) return report(project.error());
  const auto [folder, name] = project::split_path(args.program);
  auto files = (*project)->files(folder);
  if (!files) return report(files.error());
  const project::FileEntry* file = nullptr;
  for (const project::FileEntry& f : *files) {
    if (f.name == name) file = &f;
  }
  if (file == nullptr) return report(Error{Errc::NotFound, "no file " + args.program});
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto database = db::Database::open(file->item.data_dir, db::unpack_options(store));
  if (!database) return report(database.error());
  auto program = program::Program::open(std::move(*database), name, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto editor = edit::Editor::open(**program, file->item.data_dir, db::store_options(store));
  if (!editor) return report(editor.error());
  auto guids = program::GuidNames::load(install.selected->root);
  if (!guids) return report(guids.error());
  auto config = listing::ListingModel::default_config(**program);
  config.guids = &*guids;
  auto opened = listing::ListingModel::open(**program, config);
  if (!opened) return report(opened.error());
  std::unique_ptr<listing::ListingModel> model = std::move(*opened);
  (*editor)->use_model(model.get());
  std::filesystem::path binary;
  for (const ghidra_env::NativeTool& tool : ghidra_env::native_tools()) {
    if (tool.name == "decompile") binary = ghidra_env::find_native(*install.selected, tool).path.value_or(std::filesystem::path());
  }
  if (binary.empty()) return report(Error{Errc::NotFound, "the install has no decompile"});
  const decomp::Ids ids((*program)->profile());
  decomp::DecompilerPool::Options options = decomp::pool_options(store);
  options.binary = binary;
  options.processes = std::max(1, args.jobs);
  options.syntax_tree = true;
  if (args.timeout > 0) options.timeout = std::chrono::seconds(args.timeout);
  auto pool = decomp::DecompilerPool::open(*model, std::move(options));
  if (!pool) return report(pool.error());
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});

  const program::DataTypeManager& types = model->types();
  const program::FunctionManager& functions = model->functions();
  if (!args.dump.empty()) {
    // Each line's tokens: kind, text, op (its opcode) and varnode, to see what the search reads.
    const program::Function* f = model->function_at(program::Address{(*program)->addresses().default_space(), std::stoull(args.dump, nullptr, 0)});
    if (f == nullptr) return report(Error{Errc::NotFound, "no function at " + args.dump});
    std::vector<const program::Function*> one{f};
    std::shared_ptr<decomp::DecodedFunction> d;
    {
      std::string text;
      (*pool)->submit(*f, decomp::DecompilerPool::Priority::Interactive, [&](const program::Function&, Result<decomp::Decompiled> r) {
        if (r && r->status == decomp::Decompiled::Status::Ok) text = std::move(r->output);
      });
      (*pool)->wait();
      auto decoded = decomp::decode_function(ids, (*program)->addresses(), text);
      if (!decoded) return report(decoded.error());
      d = std::make_shared<decomp::DecodedFunction>(std::move(*decoded));
    }
    static const char* kKinds[] = {"syn", "var", "op", "fn", "type", "field", "bits", "label", "comment", "case"};
    for (std::size_t li = 0; li < d->lines.size(); ++li) {
      std::string row = std::to_string(li + 1) + ":";
      for (const decomp::CToken& t : d->lines[li].tokens) {
        if (t.text.empty() || t.text == " ") continue;
        row += " [" + std::string(kKinds[static_cast<int>(t.kind)]) + " '" + t.text + "'";
        if (t.op >= 0 && d->tree) {
          const int at = d->tree->op(static_cast<std::uint32_t>(t.op));
          row += " op" + std::to_string(t.op) + (at >= 0 ? "/c" + std::to_string(d->tree->ops[static_cast<std::size_t>(at)].code) : std::string());
        }
        if (t.varnode >= 0) row += " vn" + std::to_string(t.varnode);
        if (t.kind == decomp::CToken::Kind::Field) row += " T" + std::to_string(t.type) + "+" + std::to_string(t.offset);
        row += "]";
      }
      std::fprintf(out, "%s\n", row.c_str());
    }
    return 0;
  }
  // The types: those named, or --pick's.
  std::vector<std::int64_t> chosen;
  for (const std::string& path : args.types) {
    const program::DataTypeRecord* r = types.listed_named(path);
    if (r == nullptr) return report(Error{Errc::NotFound, "no type " + path});
    chosen.push_back(r->id);
  }
  if (args.pick > 0) {
    std::vector<std::pair<std::string, std::int64_t>> all;
    for (const program::DataTypeRecord* r : types.listed()) {
      if (r->kind == program::TypeKind::Composite || r->kind == program::TypeKind::Enum) all.emplace_back(types.path(r->id), r->id);
    }
    std::ranges::sort(all);
    for (const auto& [path, id] : all) {
      if (static_cast<int>(chosen.size()) >= args.pick) break;
      const auto found = edit::evidence_functions(*model, edit::type_lineage(types, id));
      if (!found.empty() && static_cast<int>(found.size()) <= args.max_functions) chosen.push_back(id);
    }
  }
  edit::EvidenceOptions evidence;
  if (args.depth >= 0) evidence.call_depth = args.depth;
  int decompiles = 0;
  const auto start = std::chrono::steady_clock::now();
  // Decompiles in batches: the outputs are kept until the batch is read.
  const auto decompile = [&](const std::vector<const program::Function*>& batch) {
    std::map<const program::Function*, std::shared_ptr<decomp::DecodedFunction>> done;
    std::mutex m;
    std::map<const program::Function*, std::string> raw;
    for (const program::Function* f : batch) {
      (*pool)->submit(*f, decomp::DecompilerPool::Priority::Batch, [&](const program::Function& g, Result<decomp::Decompiled> r) {
        if (!r || r->status != decomp::Decompiled::Status::Ok) return;
        const std::lock_guard lock(m);
        raw[&g] = std::move(r->output);
      });
    }
    (*pool)->wait();
    decompiles += static_cast<int>(batch.size());
    for (auto& [f, text] : raw) {
      auto d = decomp::decode_function(ids, (*program)->addresses(), text);
      if (d) done[f] = std::make_shared<decomp::DecodedFunction>(std::move(*d));
    }
    return done;
  };
  for (const std::int64_t id : chosen) {
    const edit::TypeLineage lineage = edit::type_lineage(types, id);
    const std::vector<edit::EvidenceFunction> found = edit::evidence_functions(*model, lineage);
    const program::DataTypeRecord* r = types.find(id);
    const std::string path = types.path(id);
    nlohmann::json head{{"type", path},
                        {"kind", r->kind == program::TypeKind::Enum ? "enum" : r->is_union ? "union" : "struct"},
                        {"lineage", lineage.types.size()}};
    nlohmann::json list = nlohmann::json::array();
    for (const edit::EvidenceFunction& f : found) list.push_back(nlohmann::json{f.entry.offset, reason_name(f.reason)});
    head["functions"] = list;
    line(out, head);
    std::vector<edit::TypeAccess> all;
    std::vector<edit::EvidenceFollow> follows;
    std::set<std::pair<program::Address, program::Address>> followed;
    const auto keep = [&](const program::Function& f, edit::FunctionEvidence ev, bool callee) {
      nlohmann::json accesses = nlohmann::json::array();
      for (const edit::TypeAccess& a : ev.accesses) {
        accesses.push_back(nlohmann::json{{"k", kind_name(a.kind)},
                                          {"off", a.offset},
                                          {"size", a.size},
                                          {"t", a.type ? (*editor)->type_text(*a.type) : std::string()},
                                          {"at", a.address.offset},
                                          {"line", a.line + 1},
                                          {"member", a.member},
                                          {"value", a.value},
                                          {"depth", a.depth},
                                          {"via", a.via},
                                          {"tok", a.from_tokens},
                                          {"text", a.text}});
      }
      if (!accesses.empty() || callee) line(out, nlohmann::json{{"type", path}, {"entry", f.entry.offset}, {"callee", callee}, {"accesses", accesses}});
      all.insert(all.end(), ev.accesses.begin(), ev.accesses.end());
      for (const edit::EvidenceFollow& g : ev.follows) {
        if (followed.insert({g.callee, g.storage}).second) follows.push_back(g);
      }
    };
    for (std::size_t at = 0; at < found.size(); at += 32) {
      std::vector<const program::Function*> batch;
      for (std::size_t i = at; i < std::min(found.size(), at + 32); ++i) {
        if (const program::Function* f = model->function_at(found[i].entry)) batch.push_back(f);
      }
      for (const auto& [f, d] : decompile(batch)) keep(*f, edit::find_evidence(**editor, functions, f->entry, *d, lineage, evidence), false);
    }
    // The callees the pointer is passed to, a level at a time.
    while (!follows.empty()) {
      std::vector<edit::EvidenceFollow> now = std::move(follows);
      follows.clear();
      std::vector<const program::Function*> batch;
      for (const edit::EvidenceFollow& g : now) {
        const program::Function* f = model->function_at(g.callee);
        if (f != nullptr && !f->external && !f->thunked && std::ranges::find(batch, f) == batch.end()) batch.push_back(f);
      }
      const auto done = decompile(batch);
      for (const edit::EvidenceFollow& g : now) {
        const program::Function* f = model->function_at(g.callee);
        const auto d = f != nullptr ? done.find(f) : done.end();
        if (d == done.end()) continue;
        keep(*f, edit::follow_evidence(**editor, functions, *d->second, g, lineage, evidence), true);
      }
    }
    const edit::EvidenceReading reading = edit::read_evidence(**editor, types, id, all, edit::ConflictOptions{});
    nlohmann::json suggestions = nlohmann::json::array();
    for (const edit::EvidenceSuggestion& s : reading.suggestions) {
      suggestions.push_back(nlohmann::json{s.offset, (*editor)->type_text(s.type), s.length, s.reads, s.writes, s.functions.size()});
    }
    nlohmann::json values = nlohmann::json::array();
    for (const edit::EnumSuggestion& s : reading.enum_values) values.push_back(nlohmann::json{s.value, s.uses});
    int conflicts = 0, straddles = 0, past = 0, kinds = 0, nomember = 0;
    for (const edit::AccessVerdict& v : reading.verdicts) {
      conflicts += v.conflicts() ? 1 : 0;
      straddles += v.straddles ? 1 : 0;
      past += v.past_end ? 1 : 0;
      kinds += v.kind_differs ? 1 : 0;
      nomember += v.no_member ? 1 : 0;
    }
    line(out, nlohmann::json{{"type", path},
                             {"summary",
                              {{"accesses", all.size()},
                               {"suggestions", suggestions},
                               {"enum_values", values},
                               {"conflicts", conflicts},
                               {"straddles", straddles},
                               {"past_end", past},
                               {"kind", kinds},
                               {"no_member", nomember},
                               {"instances", edit::type_instances(*model, lineage, 1000).size()}}}});
  }
  const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
  std::fprintf(stderr, "%zu types, %d decompiles, %.1f s\n", chosen.size(), decompiles, seconds);
  if (out != stdout) std::fclose(out);
  return 0;
}

}  // namespace geryon::cli
