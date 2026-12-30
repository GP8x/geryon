// `geryon-cli blocks`: Ghidra's code block models and the selections made with them, for
// tools/oracle/graphs/blockmodel-check.py.

#include "blocks_cmd.hh"

#include <cstdio>
#include <fstream>
#include <map>
#include <memory>
#include <set>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/analysis/block_models.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::cli {

namespace {

using analysis::BlockModel;
using analysis::BlockReference;
using analysis::ModelBlock;
using program::Address;
using program::AddressSet;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.to_string().c_str());
  return 1;
}

nlohmann::json ranges(const AddressSet& set) {
  nlohmann::json out = nlohmann::json::array();
  for (const AddressSet::Range& r : set.ranges()) out.push_back(r.first.str() + "-" + r.last.str());
  return out;
}

nlohmann::json first_start(const ModelBlock* b) { return b != nullptr ? nlohmann::json(b->first_start().str()) : nlohmann::json(nullptr); }

/// What OracleBlockModels.java's describe asks, in its order: the name, the flow type, the
/// sources, the destinations, each reference as its other block's first start, its flow type,
/// its referent and its reference.
void describe(nlohmann::json& rec, BlockModel& model, const ModelBlock* b) {
  if (b == nullptr) {
    rec["none"] = true;
    return;
  }
  rec["name"] = model.block_name(*b);
  nlohmann::json starts = nlohmann::json::array();
  for (const Address& s : b->starts) starts.push_back(s.str());
  rec["starts"] = starts;
  rec["ranges"] = ranges(b->body);
  rec["flow"] = model.flow_type(*b);
  const auto refs = [](const std::vector<BlockReference>& list, bool sources) {
    nlohmann::json out = nlohmann::json::array();
    for (const BlockReference& r : list) {
      const Address other = sources ? analysis::source_address(r) : analysis::destination_address(r);
      out.push_back({other.str(), r.type, r.referent.str(), r.reference.str()});
    }
    return out;
  };
  rec["sources"] = refs(model.sources(*b), true);
  rec["dests"] = refs(model.destinations(*b), false);
}

void write(std::FILE* out, const nlohmann::json& rec) { std::fprintf(out, "%s\n", rec.dump().c_str()); }

/// listBlocks: every block in order, every Nth described, and with externals every Nth external
/// address's block.
void list_blocks(std::FILE* out, listing::ListingModel& listing, const std::string& name, bool externals, int max,
                 const std::vector<Address>& external_addresses) {
  std::unique_ptr<BlockModel> model = analysis::make_block_model(listing, name, externals);
  std::vector<const ModelBlock*> blocks;
  for (auto it = model->blocks(); it->has_next();) blocks.push_back(it->next());
  nlohmann::json order{{"kind", "order"}, {"model", name}, {"ext", externals}, {"count", blocks.size()}};
  nlohmann::json firsts = nlohmann::json::array();
  for (const ModelBlock* b : blocks) firsts.push_back(first_start(b));
  order["starts"] = firsts;
  write(out, order);
  const std::size_t stride = std::max<std::size_t>(1, blocks.size() / static_cast<std::size_t>(std::max(1, max)));
  for (std::size_t i = 0; i < blocks.size(); i += stride) {
    nlohmann::json rec{{"kind", "block"}, {"model", name}, {"ext", externals}, {"i", i}};
    describe(rec, *model, blocks[i]);
    write(out, rec);
  }
  if (!externals) return;
  const std::size_t ext_stride = std::max<std::size_t>(1, external_addresses.size() / static_cast<std::size_t>(std::max(1, max)));
  for (std::size_t i = 0; i < external_addresses.size(); i += ext_stride) {
    nlohmann::json rec{{"kind", "external"}, {"model", name}, {"a", external_addresses[i].str()}};
    describe(rec, *model, model->block_at(external_addresses[i]));
    write(out, rec);
  }
}

}  // namespace

int run_blocks(const settings::Store& store, const BlocksArgs& args) {
  DumpArgs where_args;
  where_args.target = args.target;
  where_args.program = args.program;
  auto where = locate_program(where_args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto opened = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!opened) return report(opened.error());
  listing::ListingModel& listing = **opened;

  for (const std::string& name : args.models) {
    if (!analysis::make_block_model(listing, name)) return report(Error{Errc::InvalidArgument, "no block model " + name});
  }
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});

  if (args.cases.empty()) {
    std::set<Address> externals;
    for (const auto& [a, symbols] : listing.symbols_by_address()) {
      if (a.space->type == program::SpaceType::External) externals.insert(a);
    }
    const std::vector<Address> external_addresses(externals.begin(), externals.end());
    std::vector<std::string> models = args.models;
    if (models.empty()) {
      for (std::string_view name : analysis::block_model_names()) models.emplace_back(name);
    }
    for (const std::string& name : models) {
      list_blocks(out, listing, name, false, args.max, external_addresses);
      if (args.externals) list_blocks(out, listing, name, true, args.max, external_addresses);
    }
    if (out != stdout) std::fclose(out);
    return 0;
  }

  std::ifstream in(args.cases);
  if (!in) return report(Error{Errc::Io, "can't read " + args.cases});
  const auto parse = [&](const std::string& text) -> std::optional<Address> {
    const auto colon = text.rfind(':');
    if (colon == std::string::npos) return std::nullopt;
    const program::AddressSpace* space = (*program)->addresses().find(text.substr(0, colon));
    if (space == nullptr) return std::nullopt;
    return Address{space, std::stoull(text.substr(colon + 1), nullptr, 16)};
  };
  // getCodeBlockAt and the rest: one model of each kind for all the addresses.
  std::map<std::string, std::unique_ptr<BlockModel>> lookups;
  for (std::string line; std::getline(in, line);) {
    if (line.empty()) continue;
    const nlohmann::json c = nlohmann::json::parse(line);
    const std::string kind = c.value("kind", "");
    if (kind != "at" && kind != "subroutine" && kind != "dead" && kind != "scoped") continue;
    nlohmann::json rec{{"kind", kind}, {"a", c.at("a")}};
    const std::string text = c.at("a").get<std::string>();
    const std::optional<Address> a = text == "memory" ? std::nullopt : parse(text);
    if (!a && text != "memory") return report(Error{Errc::Parse, "no address " + text});
    if (kind == "scoped") {
      const std::string dir = c.at("dir").get<std::string>();
      rec["dir"] = dir;
      const std::optional<analysis::ScopedFlow> scoped = analysis::select_scoped_flow(listing, *a, dir == "forward");
      if (!scoped) {
        rec["invalid"] = true;
      } else {
        rec["ranges"] = ranges(scoped->set);
        if (scoped->ghidra_fails) rec["ghidra_fails"] = *scoped->ghidra_fails;
      }
      write(out, rec);
      continue;
    }
    const std::string name = c.at("model").get<std::string>();
    rec["model"] = name;
    if (kind == "at") {
      std::unique_ptr<BlockModel>& model = lookups[name];
      if (!model) model = analysis::make_block_model(listing, name);
      if (!model) return report(Error{Errc::InvalidArgument, "no block model " + name});
      rec["at"] = first_start(model->block_at(*a));
      rec["first"] = first_start(model->first_block_containing(*a));
      nlohmann::json all = nlohmann::json::array();
      for (const ModelBlock* b : model->blocks_containing(*a)) all.push_back(first_start(b));
      rec["all"] = all;
      write(out, rec);
      continue;
    }
    // Select Subroutine and Select Dead Subroutines: a new model each time, as the service gives.
    std::unique_ptr<BlockModel> model = analysis::make_block_model(listing, name);
    if (!model) return report(Error{Errc::InvalidArgument, "no block model " + name});
    AddressSet start;
    if (a) {
      start.add(*a);
    } else {
      start = listing.memory();
    }
    rec["ranges"] = ranges(kind == "dead" ? analysis::select_dead_subroutines(*model, start) : analysis::select_subroutines(*model, start));
    write(out, rec);
  }
  if (out != stdout) std::fclose(out);
  return 0;
}

}  // namespace geryon::cli
