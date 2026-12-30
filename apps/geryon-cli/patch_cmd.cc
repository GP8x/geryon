#include "patch_cmd.hh"

#include <cctype>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <map>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "edit_cmd.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/changeset/patches.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/patches.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"

namespace geryon::cli {

namespace {

using program::Address;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

std::string hex_text(const std::vector<std::byte>& bytes) { return program::hex_bytes(bytes); }

}  // namespace

int run_patch(const settings::Store& store, const PatchArgs& args) {
  if (args.offsets != "rva" && args.offsets != "file") return report(Error{Errc::InvalidArgument, "--offsets is rva or file"});
  const bool rva = args.offsets == "rva";
  if (args.action == "apply") {
    std::ifstream in(args.file, std::ios::binary);
    if (!in) return report(Error{Errc::NotFound, "can't read " + args.file});
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    EditArgs edit;
    edit.project = args.target;
    edit.program = args.program;
    edit.one_step = true;
    if (!changeset::looks_like_1337(text)) {
      edit.ops = args.file;  // a ChangeSet, as `changeset apply` takes it
      return run_edit(store, edit);
    }
    const std::string file_name = std::filesystem::path(args.file).filename().string();
    edit.make = [&](const program::Program& p, const listing::ListingModel&) -> Result<changeset::ChangeSet> {
      auto made = changeset::changeset_from_1337(p, text, rva, args.force, args.note.empty() ? "from " + file_name : args.note, "Patches from " + file_name);
      if (!made && made.error().code == Errc::InvalidArgument) return fail(Errc::InvalidArgument, made.error().message + " (--force to patch anyway)");
      if (made) made->origin = "geryon-cli patch apply";
      return made;
    };
    return run_edit(store, edit);
  }

  if (args.action != "list" && args.action != "export") return report(Error{Errc::InvalidArgument, "the action is list, export or apply"});
  DumpArgs where_args;
  where_args.target = args.target;
  where_args.program = args.program;
  auto where = locate_program(where_args);
  if (!where) return report(where.error());
  auto database = db::Database::open(where->first, db::unpack_options(store));
  if (!database) return report(database.error());
  auto install = ghidra_env::discover(store);
  if (!install.selected) return report(install.error.value_or(Error{Errc::NotFound, "no Ghidra install; languages are read from it"}));
  if (install.selected->profile == nullptr) return report(Error{Errc::Unsupported, "no compatibility profile for Ghidra " + install.selected->version});
  auto languages = lang::LanguageRegistry::scan(install.selected->root / "Ghidra" / "Processors");
  if (!languages) return report(languages.error());
  auto program = program::Program::open(std::move(*database), where->second, *languages, *install.selected->profile);
  if (!program) return report(program.error());
  auto opened = listing::ListingModel::open(**program, listing::ListingModel::default_config(**program));
  if (!opened) return report(opened.error());
  const program::Program& p = **program;
  listing::PatchQuery q;
  q.recorded = !args.unrecorded_only;
  q.unrecorded = !args.recorded_only;
  auto found = listing::find_patches(**opened, q);
  if (!found) return report(found.error());
  if (found->more) std::fprintf(stderr, "note: more than %zu patches; the first are given\n", q.max);

  std::FILE* out = stdout;
  if (!args.output.empty()) {
    out = std::fopen(args.output.c_str(), "wb");
    if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  }
  struct Close {
    std::FILE* f;
    ~Close() {
      if (f != stdout) std::fclose(f);
    }
  } close{out};
  if (args.action == "list") {
    for (const listing::PatchRow& row : found->rows) {
      nlohmann::json j{{"address", program::ghidra_address_string(row.address)}, {"length", row.length}, {"original", hex_text(row.original)},
                       {"current", hex_text(row.current)}, {"recorded", row.record.has_value()}};
      if (row.file_offset) {
        j["file_offset"] = *row.file_offset;
        j["file"] = row.file;
      }
      if (row.record) {
        j["source"] = row.record->source;
        if (!row.record->note.empty()) j["note"] = row.record->note;
        if (!row.record->time.empty()) j["time"] = row.record->time;
        j["changed_since"] = row.changed_since;
      }
      std::fprintf(out, "%s\n", j.dump().c_str());
    }
    return 0;
  }
  if (args.format == "changeset") {
    changeset::ChangeSet cs = changeset::patches_changeset(found->rows, "Patches of " + p.name());
    cs.origin = "geryon-cli patch export";
    std::fprintf(out, "%s\n", changeset::to_json(cs, true).c_str());
    return 0;
  }
  if (args.format != "1337") return report(Error{Errc::InvalidArgument, "--format is changeset or 1337"});
  std::vector<std::string> left_out;
  std::fputs(changeset::patches_1337(p, found->rows, rva, &left_out).c_str(), out);
  for (const std::string& a : left_out) std::fprintf(stderr, "note: %s has no %s; left out\n", a.c_str(), rva ? "RVA" : "file offset");
  return 0;
}

}  // namespace geryon::cli
