#include "search_cmd.hh"

#include <cstdio>

#include <nlohmann/json.hpp>

#include "dump_cmd.hh"
#include "geryon/analysis/decision_tree.hh"
#include "geryon/analysis/table_search.hh"
#include "geryon/db/database.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/settings.hh"
#include "geryon/program/program.hh"
#include "geryon/search/assembly.hh"
#include "geryon/search/bytes.hh"
#include "geryon/search/charset_rank.hh"
#include "geryon/search/instructions.hh"
#include "geryon/search/references.hh"
#include "geryon/search/scalars.hh"
#include "geryon/search/strings.hh"
#include "geryon/search/text.hh"

namespace geryon::cli {

namespace {

using program::Address;

int report(const Error& e) {
  std::fprintf(stderr, "error: %s\n", e.message.c_str());
  return 1;
}

Result<std::pair<Address, Address>> range_of(const program::Program& p, std::string_view text) {
  const std::size_t dots = text.find("..");
  const std::string_view a = dots == std::string_view::npos ? text : text.substr(0, dots);
  const std::string_view b = dots == std::string_view::npos ? text : text.substr(dots + 2);
  const std::optional<Address> first = p.addresses().parse(a), last = p.addresses().parse(b);
  if (!first || !last) return fail(Errc::Parse, "not an address or a range of them: " + std::string(text));
  if (*last < *first) return fail(Errc::Parse, "a range runs from low to high: " + std::string(text));
  return std::pair{*first, *last};
}

std::vector<std::string> split(const std::string& text, char by) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (start <= text.size()) {
    const std::size_t end = text.find(by, start);
    out.push_back(text.substr(start, end == std::string::npos ? std::string::npos : end - start));
    if (end == std::string::npos) break;
    start = end + 1;
  }
  return out;
}

std::string hex(const std::vector<std::uint8_t>& bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  for (std::uint8_t b : bytes) {
    out += kHex[b >> 4];
    out += kHex[b & 15];
  }
  return out;
}

}  // namespace

int run_search(const settings::Store& store, const SearchArgs& args) {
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
  listing::ListingModel& model = **opened;

  search::Scope scope;
  if (args.regions == "loaded") scope.regions = search::Regions::Loaded;
  else if (args.regions == "other") scope.regions = search::Regions::Other;
  else if (args.regions == "all") scope.regions = search::Regions::All;
  else return report(Error{Errc::InvalidArgument, "--regions is loaded, other or all"});
  for (const std::string& w : args.within) {
    auto r = range_of(p, w);
    if (!r) return report(r.error());
    if (!scope.within) scope.within.emplace();
    scope.within->add(r->first, r->second);
  }

  if (args.mode == "charsets") {
    // The charset picker's readings (rank_charsets): a JSON line a charset, the most readable first.
    auto r = range_of(p, args.query);
    if (!r) return report(r.error());
    std::uint64_t n = r->second.offset - r->first.offset + 1;
    if (args.query.find("..") == std::string::npos) {
      const auto unit = model.defined_unit(r->first);
      n = unit && unit->first == r->first && !unit->instruction ? unit->last.offset - unit->first.offset + 1
                                                                : static_cast<std::uint64_t>(store.get(settings::Key<std::int64_t>{"strings.charset_picker.bytes"}));
    }
    const std::vector<std::uint8_t> bytes = model.bytes(r->first, static_cast<int>(std::clamp<std::uint64_t>(n, 1, 4096)));
    if (bytes.empty()) return report(Error{Errc::NotFound, "no initialized bytes at " + r->first.str()});
    const auto readings = search::rank_charsets(bytes, args.charsets.empty() ? program::charset_names() : args.charsets, p.big_endian());
    std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
    if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
    for (const search::CharsetReading& c : readings) {
      nlohmann::json j{{"charset", c.charset},     {"text", c.text},   {"score", c.score},   {"readable", c.readable},   {"plain", c.plain},
                       {"script", c.script},       {"words", c.words}, {"own_bytes", c.own_bytes}, {"common", c.common}, {"unreadable", c.unreadable},
                       {"scripts", c.scripts}};
      std::fprintf(out, "%s\n", j.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace).c_str());
    }
    if (out != stdout) std::fclose(out);
    std::fprintf(stderr, "%zu bytes at %s read in %zu charsets\n", bytes.size(), r->first.str().c_str(), readings.size());
    return 0;
  }
  Result<std::unique_ptr<search::Search>> made = fail(Errc::InvalidArgument, "the mode is bytes, text, instructions, assembly, similar, scalars, references, tables, strings or charsets");
  if (args.mode == "bytes" || args.mode == "similar") {
    search::ByteQuery q;
    if (args.mode == "bytes") {
      const std::optional<search::ByteFormat> format = search::format_named(args.format);
      if (!format) return report(Error{Errc::InvalidArgument, "--format is hex, binary, value, float, double, string or regex"});
      q.format = *format;
      q.text = args.query;
    } else {
      auto r = range_of(p, args.query);
      if (!r) return report(r.error());
      auto pattern = search::instruction_pattern(model, r->first, r->second, args.instructions_only);
      if (!pattern) return report(pattern.error());
      for (const std::string& m : args.mask) {
        if (m == "operands") search::mask(*pattern, search::PatternMask::Operands);
        else if (m == "scalars") search::mask(*pattern, search::PatternMask::Scalars);
        else if (m == "addresses") search::mask(*pattern, search::PatternMask::Addresses);
        else if (m == "data") search::mask(*pattern, search::PatternMask::Data);
        else return report(Error{Errc::InvalidArgument, "--mask takes operands, scalars, addresses and data"});
      }
      const search::BytePattern bytes = search::combined(*pattern);
      if (args.pattern_only) {
        nlohmann::json out{{"binary", search::ghidra_binary(bytes)}, {"hex", search::ghidra_hex(bytes)}, {"yara", search::yara_string(bytes)}, {"pattern", bytes.text()}};
        std::printf("%s\n", out.dump().c_str());
        return 0;
      }
      q.text = bytes.text();
    }
    q.size = args.size;
    q.is_signed = !args.is_unsigned;
    if (args.endian == "big") q.big_endian = true;
    else if (args.endian == "little") q.big_endian = false;
    else if (!args.endian.empty()) return report(Error{Errc::InvalidArgument, "--endian is big or little"});
    q.charset = args.charset;
    q.case_sensitive = args.case_sensitive;
    q.escapes = args.escapes;
    q.alignment = args.align == 0 ? 1 : args.align;
    if (!args.code_units.empty()) {
      q.instructions = q.defined_data = q.undefined_data = false;
      for (const std::string& c : args.code_units) {
        if (c == "instructions") q.instructions = true;
        else if (c == "defined") q.defined_data = true;
        else if (c == "undefined") q.undefined_data = true;
        else return report(Error{Errc::InvalidArgument, "--code-units takes instructions, defined and undefined"});
      }
    }
    made = search::find_bytes(p, &model, q, scope, args.max);
  } else if (args.mode == "text") {
    search::TextQuery q;
    q.text = args.query;
    const std::optional<search::TextMatch> match = search::match_named(args.match);
    if (!match) return report(Error{Errc::InvalidArgument, "--match is glob, contains, starts_with, exact or regex"});
    q.match = *match;
    q.case_sensitive = args.case_sensitive;
    q.whole_word = args.whole_word;
    q.source = args.displayed ? search::TextSource::Displayed : search::TextSource::Fields;
    if (!args.fields.empty()) {
      search::TextFields f{false, false, false, false, false};
      for (const std::string& name : args.fields) {
        if (name == "comments") f.plate = f.pre = f.eol = f.repeatable = f.post = true;
        else if (name == "plate") f.plate = true;
        else if (name == "pre") f.pre = true;
        else if (name == "eol") f.eol = true;
        else if (name == "repeatable") f.repeatable = true;
        else if (name == "post") f.post = true;
        else if (name == "labels") f.labels = true;
        else if (name == "functions") f.functions = true;
        else if (name == "mnemonics") f.instruction_mnemonics = true;
        else if (name == "operands") f.instruction_operands = true;
        else if (name == "data-mnemonics") f.data_mnemonics = true;
        else if (name == "data-values") f.data_values = true;
        else return report(Error{Errc::InvalidArgument, "no field " + name});
      }
      q.fields = f;
    }
    made = search::find_text(model, q, scope, args.max);
  } else if (args.mode == "instructions") {
    search::SequenceQuery q;
    q.lines = split(args.query, ';');
    const std::optional<search::TextMatch> match = search::match_named(args.match);
    if (!match) return report(Error{Errc::InvalidArgument, "--match is glob, contains, starts_with, exact or regex"});
    q.match = *match;
    q.case_sensitive = args.case_sensitive;
    q.gap = args.gap;
    made = search::find_sequence(model, q, scope, args.max);
  } else if (args.mode == "assembly") {
    search::AssemblyQuery q;
    q.lines = split(args.query, ';');
    if (!args.at.empty()) {
      auto r = range_of(p, args.at);
      if (!r) return report(r.error());
      q.at = r->first;
    }
    q.code_only = args.code_only;
    if (args.pattern_only) {
      // Each line's encodings, a JSON line each: its pattern, as YARA has it, its wildcards' values.
      auto got = search::assemble_lines(model, q);
      if (!got) return report(got.error());
      std::size_t n = 0;
      for (std::size_t i = 0; i < got->size(); ++i) {
        for (const search::LineEncoding& e : (*got)[i]) {
          nlohmann::json choices = nlohmann::json::object();
          for (const auto& [name, value] : e.choices) choices[name] = value;
          nlohmann::json j{{"line", i + 1}, {"pattern", e.pattern.text()}, {"yara", search::yara_string(e.pattern)}, {"choices", choices}};
          std::printf("%s\n", j.dump().c_str());
          ++n;
        }
      }
      std::fprintf(stderr, "%zu encodings of %zu lines\n", n, got->size());
      return 0;
    }
    made = search::find_assembly(model, q, scope, args.max);
  } else if (args.mode == "scalars") {
    auto q = search::parse_scalars(args.query);
    if (!q) return report(q.error());
    q->instructions = !args.no_instructions;
    q->data = !args.no_data;
    q->include_referenced = args.include_referenced;
    made = search::find_scalars(model, *q, scope, args.max);
  } else if (args.mode == "references") {
    search::ReferenceQuery q;
    for (const std::string& t : split(args.query, ',')) {
      auto r = range_of(p, t);
      if (!r) return report(r.error());
      q.targets.add(r->first, r->second);
    }
    q.alignment = args.align;
    q.pointers = !args.no_pointers;
    q.image_relative = args.image_relative;
    made = search::find_references(model, q, scope, args.max);
  } else if (args.mode == "tables") {
    analysis::TableQuery q;
    q.minimum_length = args.min_length > 0 ? args.min_length : 3;
    q.alignment = static_cast<int>(args.align);
    q.skip = args.skip;
    made = analysis::find_address_tables(model, q, scope, args.max);
  } else if (args.mode == "strings") {
    search::StringQuery q;
    q.min_length = args.min_length > 0 ? args.min_length : 5;
    q.alignment = args.align > 0 ? static_cast<int>(args.align) : 1;
    q.null_terminated = !args.no_null;
    q.pascal = args.pascal;
    q.ascii = !args.no_ascii;
    q.charsets = args.charsets;
    q.defined = args.defined;
    q.words_only = args.words_only;
    if (!args.word_model.empty()) {
      // A .sng file, or one by name in the install's stringngrams, as NGramUtils finds it.
      std::filesystem::path file = args.word_model;
      if (!std::filesystem::exists(file)) {
        std::string name = args.word_model;
        if (!name.ends_with(".sng")) name += ".sng";
        file = analysis::find_data_file(analysis::module_data_dirs(install.selected->root), std::filesystem::path("stringngrams") / name);
      }
      auto loaded = search::StringModel::load(file);
      if (!loaded) return report(loaded.error());
      q.words = std::make_shared<const search::StringModel>(std::move(*loaded));
    } else if (args.words_only) {
      return report(Error{Errc::InvalidArgument, "--words-only needs a --word-model"});
    }
    q.align_start = !args.no_align_start;
    q.break_on_ref = !args.no_break_on_ref;
    q.exclude_codec_errors = !args.keep_codec_errors;
    q.exclude_control = !args.keep_control;
    q.required_script = args.required_script;
    q.allow_latin = !args.no_latin;
    q.allow_common = !args.no_common;
    q.allow_other = !args.no_other_scripts;
    if (args.require_valid) {
      // The word model's file again, read as Encoded Strings reads it.
      std::filesystem::path file = args.word_model.empty() ? std::filesystem::path("StringModel.sng") : std::filesystem::path(args.word_model);
      if (!std::filesystem::exists(file)) {
        std::string name = file.string();
        if (!name.ends_with(".sng")) name += ".sng";
        file = analysis::find_data_file(analysis::module_data_dirs(install.selected->root), std::filesystem::path("stringngrams") / name);
      }
      auto loaded = search::TrigramModel::load(file);
      if (!loaded) return report(loaded.error());
      q.valid = std::make_shared<const search::TrigramModel>(std::move(*loaded));
      q.require_valid = true;
    }
    made = search::find_strings(model, q, scope, args.max);
  }
  if (!made) return report(made.error());
  (*made)->run();
  const search::Results& results = (*made)->results();
  std::FILE* out = args.output.empty() ? stdout : std::fopen(args.output.c_str(), "w");
  if (out == nullptr) return report(Error{Errc::Io, "can't write " + args.output});
  for (const search::Match& m : results.matches) {
    nlohmann::json j{{"address", m.address.str()}, {"length", m.length}};
    if (!m.field.empty()) j["field"] = m.field;
    if (!m.text.empty()) j["text"] = m.text;
    if (m.size != 0) j["match"] = {m.start, m.size};
    if (!m.bytes.empty()) j["bytes"] = hex(m.bytes);
    if (m.value) j["value"] = *m.value;
    if (m.bits != 0) {
      j["bits"] = m.bits;
      j["signed"] = m.is_signed;
    }
    if (m.to) j["to"] = m.to->str();
    if (m.word) j["word"] = *m.word;
    std::fprintf(out, "%s\n", j.dump().c_str());
  }
  if (out != stdout) std::fclose(out);
  std::fprintf(stderr, "%zu matches%s\n", results.matches.size(), results.more ? ", and more past --max" : "");
  if (const search::EncodedStats* st = search::encoded_stats(**made); st != nullptr && st->total > 0) {
    std::fprintf(stderr, "charsets: %zu strings, left out: %zu too short, %zu codec errors, %zu control characters, %zu without the script, %zu other scripts, %zu Latin, %zu Common, %zu invalid\n",
                 st->total, st->length, st->codec_errors, st->control, st->required_script, st->other_scripts, st->latin, st->common, st->invalid);
  }
  if (!results.problem.empty()) return report(Error{Errc::Io, results.problem});
  return 0;
}

}  // namespace geryon::cli
