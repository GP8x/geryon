// p.search: the Search panel's modes for scripts: bytes, text, instruction sequences,
// code like a selection's, scalars, possible references and address tables, each giving a
// SearchResults that combines with others as the panel's tabs do.

#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/pair.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/analysis/decision_tree.hh"
#include "geryon/analysis/table_search.hh"
#include "geryon/changeset/replace.hh"
#include "geryon/changeset/strings.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/search/assembly.hh"
#include "geryon/search/bytes.hh"
#include "geryon/search/instructions.hh"
#include "geryon/search/references.hh"
#include "geryon/search/scalars.hh"
#include "geryon/program/settings.hh"
#include "geryon/search/charset_rank.hh"
#include "geryon/search/strings.hh"
#include "geryon/search/text.hh"
#include "host.hh"

namespace geryon::script::detail {

namespace {

constexpr std::size_t kDefaultMax = 5000;

struct PySearchMatch {
  ViewPtr view;
  search::Match match;
};

struct PySearchResults {
  ViewPtr view;
  std::vector<search::Match> matches;
  bool more = false;
};

[[nodiscard]] search::Scope scope_of(const ViewPtr& view, const std::string& regions, nb::handle within) {
  search::Scope scope;
  if (regions == "loaded") {
    scope.regions = search::Regions::Loaded;
  } else if (regions == "other") {
    scope.regions = search::Regions::Other;
  } else if (regions == "all") {
    scope.regions = search::Regions::All;
  } else {
    throw nb::value_error("regions is 'loaded', 'other' or 'all'");
  }
  scope.within = addresses_within(view, within);
  return scope;
}

/// Runs a search to its end, a slice at a time; Ctrl+C, or the application's cancel, ends it.
[[nodiscard]] PySearchResults run(const ViewPtr& view, Result<std::unique_ptr<search::Search>> made) {
  if (!made) raise(made.error());
  search::Search& s = **made;
  while (s.step(std::chrono::milliseconds(50))) {
    const NoSync holding;  // looking for signals can run Python
    if (PyErr_CheckSignals() != 0) throw nb::python_error();
    if (Host::get().cancel_requested()) {
      PyErr_SetNone(PyExc_KeyboardInterrupt);
      throw nb::python_error();
    }
  }
  if (!s.results().problem.empty()) raise_error("Error", s.results().problem);
  return {view, s.results().matches, s.results().more};
}

[[nodiscard]] std::vector<std::string> names(nb::handle value) {
  if (value.is_none()) return {};
  if (PyUnicode_Check(value.ptr())) return {nb::cast<std::string>(value)};
  return nb::cast<std::vector<std::string>>(value);
}

[[nodiscard]] search::TextMatch match_of(const std::string& name) {
  const std::optional<search::TextMatch> m = search::match_named(name);
  if (!m) throw nb::value_error("match is 'glob', 'contains', 'starts_with', 'exact' or 'regex'");
  return *m;
}

[[nodiscard]] search::InstructionPattern pattern_of(const ViewPtr& view, nb::handle start, nb::handle end, nb::handle mask, bool instructions_only) {
  listing::ListingModel& model = view->live();
  auto pattern = search::instruction_pattern(model, to_address(view, start), to_address(view, end), instructions_only);
  if (!pattern) raise(pattern.error());
  for (const std::string& m : names(mask)) {
    if (m == "operands") search::mask(*pattern, search::PatternMask::Operands);
    else if (m == "scalars") search::mask(*pattern, search::PatternMask::Scalars);
    else if (m == "addresses") search::mask(*pattern, search::PatternMask::Addresses);
    else if (m == "data") search::mask(*pattern, search::PatternMask::Data);
    else throw nb::value_error("mask takes 'operands', 'scalars', 'addresses' and 'data'");
  }
  return std::move(*pattern);
}

[[nodiscard]] PySearchResults combined(const PySearchResults& a, const PySearchResults& b, search::Combine how) {
  return {a.view, search::combine(a.matches, b.matches, how), false};
}

[[nodiscard]] nb::object bytes_of(const std::vector<std::uint8_t>& bytes) {
  return nb::steal(PyBytes_FromStringAndSize(reinterpret_cast<const char*>(bytes.data()), static_cast<Py_ssize_t>(bytes.size())));
}

}  // namespace

void bind_search(nb::module_& m) {
  nb::class_<PySearchMatch>(m, "SearchMatch", "One thing a search found.")
      .def_prop_ro("address", [](const PySearchMatch& s) { return PyAddress{s.view, s.match.address}; }, "Where it is.")
      .def_prop_ro("length", [](const PySearchMatch& s) { return s.match.length; }, "The bytes it covers.")
      .def_prop_ro("field", [](const PySearchMatch& s) -> std::optional<std::string> {
        if (s.match.field.empty()) return std::nullopt;
        return s.match.field;
      }, "A text search's field (``'EOL Comment'``, ``'Label'``, ``'Operands'`` …), a possible reference's kind (``'Pointer'``, ``'Image-relative'``); else None.")
      .def_prop_ro("text", [](const PySearchMatch& s) { return s.match.text; },
                   "The field's line; for bytes, what they are as the format reads them; the instructions of a sequence; a scalar's code unit.")
      .def_prop_ro("span", [](const PySearchMatch& s) -> std::optional<std::pair<std::size_t, std::size_t>> {
        if (s.match.size == 0) return std::nullopt;
        return std::pair{s.match.start, s.match.start + s.match.size};
      }, "Where in ``text`` a text search matched, ``(start, end)`` in its UTF-8 bytes; else None.")
      .def_prop_ro("bytes", [](const PySearchMatch& s) { return bytes_of(s.match.bytes); }, "A memory search's bytes, as found.")
      .def_prop_ro("value", [](const PySearchMatch& s) { return s.match.value; },
                   "A scalar's value (signed or unsigned as it is); 1 where a possible reference is stored already, else 0; a table's entries.")
      .def_prop_ro("bits", [](const PySearchMatch& s) -> std::optional<int> {
        if (s.match.bits == 0) return std::nullopt;
        return s.match.bits;
      }, "A scalar's width.")
      .def_prop_ro("signed", [](const PySearchMatch& s) { return s.match.is_signed; }, "Whether a scalar is signed.")
      .def_prop_ro("to", [](const PySearchMatch& s) -> std::optional<PyAddress> {
        if (!s.match.to) return std::nullopt;
        return PyAddress{s.view, *s.match.to};
      }, "What a possible reference points to; a table's first entry.")
      .def_prop_ro("word", [](const PySearchMatch& s) { return s.match.word; },
                   "A string's Is Word: whether the word model takes it for text; None without a model.")
      .def("__repr__", [](const PySearchMatch& s) {
        std::string out = "<SearchMatch " + address_text(s.match.address);
        if (!s.match.field.empty()) out += " " + s.match.field;
        if (!s.match.text.empty()) out += " " + s.match.text;
        return out + ">";
      });

  nb::class_<PySearchResults>(m, "SearchResults",
                              "What a search found, in address order. Results combine as the Search panel's tabs do, by where each match starts: ``a | b``, "
                              "``a & b`` (the longer match kept where both have one), ``a - b``, ``a ^ b``.")
      .def("__len__", [](const PySearchResults& r) { return r.matches.size(); })
      .def("__getitem__", [](const PySearchResults& r, Py_ssize_t i) {
        const auto n = static_cast<Py_ssize_t>(r.matches.size());
        if (i < 0) i += n;
        if (i < 0 || i >= n) throw nb::index_error("no match there");
        return PySearchMatch{r.view, r.matches[static_cast<std::size_t>(i)]};
      })
      .def("__iter__", [](const PySearchResults& r) {
        std::vector<PySearchMatch> all;
        all.reserve(r.matches.size());
        for (const search::Match& x : r.matches) all.push_back({r.view, x});
        return nb::iter(nb::cast(std::move(all)));
      })
      .def_prop_ro("more", [](const PySearchResults& r) { return r.more; }, "Whether there were more than ``max`` matches.")
      .def_prop_ro("addresses", [](const PySearchResults& r) {
        PyAddressSet out{r.view, {}};
        for (const search::Match& x : r.matches) {
          out.set.add(x.address, program::Address{x.address.space, x.address.offset + std::max<std::uint64_t>(x.length, 1) - 1});
        }
        return out;
      }, "Every match's bytes, as an AddressSet.")
      .def("__or__", [](const PySearchResults& a, const PySearchResults& b) { return combined(a, b, search::Combine::Union); })
      .def("__and__", [](const PySearchResults& a, const PySearchResults& b) { return combined(a, b, search::Combine::Intersect); })
      .def("__sub__", [](const PySearchResults& a, const PySearchResults& b) { return combined(a, b, search::Combine::AMinusB); })
      .def("__xor__", [](const PySearchResults& a, const PySearchResults& b) { return combined(a, b, search::Combine::Xor); })
      .def("__repr__", [](const PySearchResults& r) { return "<SearchResults " + std::to_string(r.matches.size()) + (r.more ? "+" : "") + ">"; });

  nb::class_<PySearchApi>(
      m, "Search",
      "The program's searches (``p.search``), as the Search panel's modes. Each looks in ``regions`` ('loaded' blocks by default, 'other' or 'all'), "
      "``within`` an address set, range, block or function when given, and stops after ``max`` matches.")
      .def(
          "bytes",
          [](const PySearchApi& s, const std::string& text, const std::string& format, int size, bool is_signed, std::optional<std::string> endian, const std::string& charset,
             bool case_sensitive, bool escapes, std::uint64_t align, nb::handle code_units, const std::string& regions, nb::handle within, std::size_t max) {
            search::ByteQuery q;
            const std::optional<search::ByteFormat> f = search::format_named(format);
            if (!f) throw nb::value_error("format is 'hex', 'binary', 'value', 'float', 'double', 'string' or 'regex'");
            q.format = *f;
            q.text = text;
            q.size = size;
            q.is_signed = is_signed;
            if (endian) {
              if (*endian != "big" && *endian != "little") throw nb::value_error("endian is 'big' or 'little'");
              q.big_endian = *endian == "big";
            }
            q.charset = charset;
            q.case_sensitive = case_sensitive;
            q.escapes = escapes;
            q.alignment = align;
            const std::vector<std::string> units = names(code_units);
            if (!units.empty()) {
              q.instructions = q.defined_data = q.undefined_data = false;
              for (const std::string& u : units) {
                if (u == "instructions") q.instructions = true;
                else if (u == "defined") q.defined_data = true;
                else if (u == "undefined") q.undefined_data = true;
                else throw nb::value_error("code_units takes 'instructions', 'defined' and 'undefined'");
              }
            }
            listing::ListingModel& model = s.view->live();
            return run(s.view, search::find_bytes(model.program(), &model, q, scope_of(s.view, regions, within), max));
          },
          nb::arg("text"), nb::arg("format") = "hex", nb::kw_only(), nb::arg("size") = 4, nb::arg("signed") = true, nb::arg("endian") = nb::none(),
          nb::arg("charset") = "US-ASCII", nb::arg("case") = false, nb::arg("escapes") = false, nb::arg("align") = 1, nb::arg("code_units") = nb::none(),
          nb::arg("regions") = "loaded", nb::arg("within") = nb::none(), nb::arg("max") = kDefaultMax,
          "Bytes in memory. ``format``: 'hex' (bytes as written, ``?`` for any nibble), 'binary' (a byte a group), 'value' (numbers of ``size`` bytes, "
          "``signed`` or not, in the program's byte order or ``endian``), 'float', 'double', 'string' (in ``charset``, with ``escapes``), 'regex' (over "
          "the bytes as Latin-1). ``case`` matters for strings and regex. Only at multiples of ``align``, and only in the ``code_units`` named "
          "('instructions', 'defined', 'undefined').")
      .def(
          "text",
          [](const PySearchApi& s, const std::string& pattern, nb::handle fields, const std::string& match, bool case_sensitive, bool whole_word, bool displayed,
             const std::string& regions, nb::handle within, std::size_t max) {
            search::TextQuery q;
            q.text = pattern;
            q.match = match_of(match);
            q.case_sensitive = case_sensitive;
            q.whole_word = whole_word;
            q.source = displayed ? search::TextSource::Displayed : search::TextSource::Fields;
            const std::vector<std::string> chosen = names(fields);
            if (!chosen.empty()) {
              search::TextFields f{false, false, false, false, false};
              for (const std::string& n : chosen) {
                if (n == "comments") f.plate = f.pre = f.eol = f.repeatable = f.post = true;
                else if (n == "plate") f.plate = true;
                else if (n == "pre") f.pre = true;
                else if (n == "eol") f.eol = true;
                else if (n == "repeatable") f.repeatable = true;
                else if (n == "post") f.post = true;
                else if (n == "labels") f.labels = true;
                else if (n == "functions") f.functions = true;
                else if (n == "mnemonics") f.instruction_mnemonics = true;
                else if (n == "operands") f.instruction_operands = true;
                else if (n == "data_mnemonics") f.data_mnemonics = true;
                else if (n == "data_values") f.data_values = true;
                else throw nb::value_error(("no field " + n).c_str());
              }
              q.fields = f;
            }
            return run(s.view, search::find_text(s.view->live(), q, scope_of(s.view, regions, within), max));
          },
          nb::arg("pattern"), nb::kw_only(), nb::arg("fields") = nb::none(), nb::arg("match") = "glob", nb::arg("case") = false, nb::arg("whole_word") = false,
          nb::arg("displayed") = false, nb::arg("regions") = "loaded", nb::arg("within") = nb::none(), nb::arg("max") = kDefaultMax,
          "Words in the program's fields, as the listing shows them. ``fields``: 'comments' (or 'plate', 'pre', 'eol', 'repeatable', 'post'; the "
          "default), 'labels', 'functions' (signatures and variables), 'mnemonics', 'operands', 'data_mnemonics', 'data_values'. ``match``: 'glob' "
          "(``*`` and ``?``), 'contains', 'starts_with', 'exact' or 'regex'. ``displayed``: every field as laid out instead.")
      .def(
          "instructions",
          [](const PySearchApi& s, nb::handle lines, const std::string& match, bool case_sensitive, int gap, const std::string& regions, nb::handle within, std::size_t max) {
            search::SequenceQuery q;
            if (PyUnicode_Check(lines.ptr())) {
              const std::string text = nb::cast<std::string>(lines);
              std::size_t start = 0;
              while (start <= text.size()) {
                const std::size_t end = text.find('\n', start);
                q.lines.push_back(text.substr(start, end == std::string::npos ? std::string::npos : end - start));
                if (end == std::string::npos) break;
                start = end + 1;
              }
            } else {
              q.lines = nb::cast<std::vector<std::string>>(lines);
            }
            q.match = match_of(match);
            q.case_sensitive = case_sensitive;
            q.gap = gap;
            return run(s.view, search::find_sequence(s.view->live(), q, scope_of(s.view, regions, within), max));
          },
          nb::arg("lines"), nb::kw_only(), nb::arg("match") = "glob", nb::arg("case") = false, nb::arg("gap") = 8, nb::arg("regions") = "loaded",
          nb::arg("within") = nb::none(), nb::arg("max") = kDefaultMax,
          "Instructions in a row, a line each (a list, or one string of lines), matched against their text as the listing shows it: "
          "``['push rbp', 'mov rbp*rsp']``. A glob line is the whole instruction; ``'...'`` lets up to ``gap`` instructions come between.")
      .def(
          "assembly",
          [](const PySearchApi& s, nb::handle lines, nb::handle at, bool code_only, const std::string& regions, nb::handle within, std::size_t max) {
            search::AssemblyQuery q;
            if (PyUnicode_Check(lines.ptr())) {
              const std::string text = nb::cast<std::string>(lines);
              std::size_t start = 0;
              while (start <= text.size()) {
                const std::size_t end = text.find('\n', start);
                q.lines.push_back(text.substr(start, end == std::string::npos ? std::string::npos : end - start));
                if (end == std::string::npos) break;
                start = end + 1;
              }
            } else {
              q.lines = nb::cast<std::vector<std::string>>(lines);
            }
            if (!at.is_none()) q.at = to_address(s.view, at);
            q.code_only = code_only;
            return run(s.view, search::find_assembly(s.view->live(), q, scope_of(s.view, regions, within), max));
          },
          nb::arg("lines"), nb::kw_only(), nb::arg("at") = nb::none(), nb::arg("code_only") = false, nb::arg("regions") = "loaded", nb::arg("within") = nb::none(),
          nb::arg("max") = kDefaultMax,
          "Instructions in a row by their assembly, a line each (a list, or one string of lines), with wildcards in backticks: ``'`Q1`'`` "
          "for an operand, ``'`Q1[0..0x10]`'`` a number in a range, ``'`Q1/R.X`'`` a register whose name matches, ``'`!Q1`'`` an "
          "operand in any of its forms. Each line's every encoding is looked for in memory, the lines one after another, where the "
          "program's context agrees (Ghidra's WildcardAssembler). Lines are assembled as if ``at`` (the scope's start by default), "
          "which is what branch distances are from; ``code_only``: only where each instruction starts, as disassembled.\n\n"
          "    >>> p.search.assembly(['PUSH RBP', 'MOV RBP,`Q1`'])")
      .def(
          "similar",
          [](const PySearchApi& s, nb::handle start, nb::handle end, nb::handle mask, bool instructions_only, const std::string& regions, nb::handle within, std::size_t max) {
            const search::InstructionPattern p = pattern_of(s.view, start, end, mask, instructions_only);
            search::ByteQuery q;
            q.text = search::combined(p).text();
            listing::ListingModel& model = s.view->live();
            return run(s.view, search::find_bytes(model.program(), &model, q, scope_of(s.view, regions, within), max));
          },
          nb::arg("start"), nb::arg("end"), nb::kw_only(), nb::arg("mask") = nb::none(), nb::arg("instructions_only") = false, nb::arg("regions") = "loaded",
          nb::arg("within") = nb::none(), nb::arg("max") = kDefaultMax,
          "Code like what's from ``start`` to ``end``: its instructions' bytes with what ``mask`` names left out ('operands', 'scalars', 'addresses', "
          "'data'), as Ghidra's Instruction Pattern Search.")
      .def(
          "pattern_of",
          [](const PySearchApi& s, nb::handle start, nb::handle end, nb::handle mask, bool instructions_only) {
            const search::BytePattern p = search::combined(pattern_of(s.view, start, end, mask, instructions_only));
            nb::dict out;
            out["pattern"] = p.text();
            out["binary"] = search::ghidra_binary(p);
            out["hex"] = search::ghidra_hex(p);
            out["yara"] = search::yara_string(p);
            return out;
          },
          nb::arg("start"), nb::arg("end"), nb::kw_only(), nb::arg("mask") = nb::none(), nb::arg("instructions_only") = false,
          "What ``similar`` looks for, as text: ``'pattern'`` (hex with [bits] bytes, what ``bytes()`` takes), and Ghidra's ``'binary'`` and ``'hex'`` search "
          "strings and its ``'yara'`` string.")
      .def(
          "scalars",
          [](const PySearchApi& s, nb::handle values, bool instructions, bool data, bool include_referenced, const std::string& regions, nb::handle within, std::size_t max) {
            const std::string text = PyLong_Check(values.ptr()) ? nb::cast<std::string>(nb::str(values)) : nb::cast<std::string>(values);
            auto q = search::parse_scalars(text);
            if (!q) raise(q.error());
            q->instructions = instructions;
            q->data = data;
            q->include_referenced = include_referenced;
            return run(s.view, search::find_scalars(s.view->live(), *q, scope_of(s.view, regions, within), max));
          },
          nb::arg("values"), nb::kw_only(), nb::arg("instructions") = true, nb::arg("data") = true, nb::arg("include_referenced") = false, nb::arg("regions") = "loaded",
          nb::arg("within") = nb::none(), nb::arg("max") = kDefaultMax,
          "Constants in instructions' operands and in data: a value, or text of values and ranges (``'0x10..0xff, -1'``); each scalar read signed and "
          "unsigned. Operands with a reference are left out unless ``include_referenced``.")
      .def(
          "references_to",
          [](const PySearchApi& s, nb::handle targets, std::uint64_t align, bool pointers, bool image_relative, const std::string& regions, nb::handle within, std::size_t max) {
            search::ReferenceQuery q;
            // A set, a range, a block or a pair of addresses as within= takes them; anything else
            // that says where (an address, a name, a function's entry) is one address.
            if (nb::isinstance<PyAddressSet>(targets) || nb::isinstance<PyAddressRange>(targets) || nb::isinstance<PyBlock>(targets) || PyTuple_Check(targets.ptr())) {
              std::optional<program::AddressSet> set = addresses_within(s.view, targets);
              if (!set) throw nb::value_error("targets: an address, a range, a set or a block");
              q.targets = std::move(*set);
            } else {
              const program::Address at = to_address(s.view, targets);
              q.targets.add(at, at);
            }
            q.alignment = align;
            q.pointers = pointers;
            q.image_relative = image_relative;
            return run(s.view, search::find_references(s.view->live(), q, scope_of(s.view, regions, within), max));
          },
          nb::arg("targets"), nb::kw_only(), nb::arg("align") = 0, nb::arg("pointers") = true, nb::arg("image_relative") = false, nb::arg("regions") = "loaded",
          nb::arg("within") = nb::none(), nb::arg("max") = kDefaultMax,
          "Where memory holds a pointer to ``targets`` (an address, or a set, range, block or pair of addresses; or, with ``image_relative``, a 32-bit "
          "offset from the image base to them), referenced or not: "
          "``match.to`` is what it points to, ``match.value`` 1 where the reference is stored already. Only at multiples of ``align`` (the "
          "language's instruction alignment by default).")
      .def(
          "replace",
          [](const PySearchApi& s, const std::string& find, const std::string& replacement, nb::handle kinds, bool regex, bool case_sensitive, bool whole_word,
             std::size_t max) {
            changeset::ReplaceQuery q;
            q.find = find;
            q.replace = replacement;
            q.regex = regex;
            q.case_sensitive = case_sensitive;
            q.whole_word = whole_word;
            const std::vector<std::string> chosen = names(kinds);
            if (chosen.empty()) {
              q.kinds = {changeset::ReplaceKind::Labels, changeset::ReplaceKind::Functions};
            }
            for (const std::string& k : chosen) {
              const std::optional<changeset::ReplaceKind> kind = changeset::replace_kind_named(k);
              if (!kind) throw nb::value_error(("no kind " + k + ": labels, functions, namespaces, classes, parameters, local_variables, comments, datatypes, "
                                                "datatype_fields, enum_values, datatype_comments, datatype_categories, memory_blocks or program_trees").c_str());
              q.kinds.insert(*kind);
            }
            auto found = changeset::find_replacements(s.view->live(), q, max);
            if (!found) raise(found.error());
            for (const changeset::ReplaceRow& r : found->rows) {
              if (r.status == changeset::ReplaceRow::Status::Error) raise_error("Conflict", r.type + " " + r.original + " can't be renamed to " + r.preview + ": " + r.message);
            }
            return make_changeset(s.view, changeset::replacement_changeset(found->rows, "Replace \"" + q.find + "\" with \"" + q.replace + "\""));
          },
          nb::arg("find"), nb::arg("replace"), nb::kw_only(), nb::arg("kinds") = nb::none(), nb::arg("regex") = false, nb::arg("case") = false,
          nb::arg("whole_word") = false, nb::arg("max") = kDefaultMax,
          "Search and replace: every match of ``find`` in the names and comments of the ``kinds`` named (labels and functions by "
          "default) replaced, as a ChangeSet to look at or ``apply()``, one step of undo. ``regex``: ``find`` is a regular expression and "
          "``$1`` in ``replace`` a group. A change that can't be made (a name that's taken where names are unique, a built-in type) raises "
          "gy.Conflict.")
      .def(
          "strings",
          [](const PySearchApi& s, int min_length, int alignment, bool null_terminated, bool ascii, nb::handle charsets, bool pascal,
             const std::optional<std::string>& word_model, bool words_only, bool align_start, bool break_on_ref, bool exclude_codec_errors, bool exclude_control,
             const std::string& required_script, bool allow_latin, bool allow_common, bool allow_other, bool require_valid, bool defined, const std::string& regions,
             nb::handle within, std::size_t max) {
            search::StringQuery q;
            q.min_length = min_length;
            q.alignment = alignment;
            q.null_terminated = null_terminated;
            q.ascii = ascii;
            q.charsets = names(charsets);
            q.pascal = pascal;
            q.defined = defined;
            // A .sng file, or one by name in the install's stringngrams, as NGramUtils finds it.
            const auto model_file = [](const std::string& given) {
              std::filesystem::path file = given;
              std::error_code ec;
              if (!std::filesystem::is_regular_file(file, ec)) {
                const Host::Ghidra* ghidra = unwrap(Host::get().ghidra());
                const std::string name = given.ends_with(".sng") ? given : given + ".sng";
                file = analysis::find_data_file(analysis::module_data_dirs(ghidra->install.root), std::filesystem::path("stringngrams") / name);
              }
              return file;
            };
            if (word_model && !word_model->empty()) {
              q.words = std::make_shared<const search::StringModel>(unwrap(search::StringModel::load(model_file(*word_model))));
            } else if (words_only) {
              throw nb::value_error("words_only needs a word_model");
            }
            q.words_only = words_only;
            q.align_start = align_start;
            q.break_on_ref = break_on_ref;
            q.exclude_codec_errors = exclude_codec_errors;
            q.exclude_control = exclude_control;
            q.required_script = required_script;
            q.allow_latin = allow_latin;
            q.allow_common = allow_common;
            q.allow_other = allow_other;
            if (require_valid) {
              q.valid = std::make_shared<const search::TrigramModel>(unwrap(search::TrigramModel::load(model_file(word_model && !word_model->empty() ? *word_model : "StringModel.sng"))));
              q.require_valid = true;
            }
            return run(s.view, search::find_strings(s.view->live(), q, scope_of(s.view, regions, within), max));
          },
          nb::kw_only(), nb::arg("min_length") = 5, nb::arg("alignment") = 1, nb::arg("null_terminated") = true, nb::arg("ascii") = true, nb::arg("charsets") = nb::none(),
          nb::arg("pascal") = false, nb::arg("word_model") = nb::none(), nb::arg("words_only") = false, nb::arg("align_start") = true, nb::arg("break_on_ref") = true,
          nb::arg("exclude_codec_errors") = true, nb::arg("exclude_control") = true, nb::arg("required_script") = "", nb::arg("allow_latin") = true,
          nb::arg("allow_common") = true, nb::arg("allow_other") = true, nb::arg("require_valid") = false, nb::arg("defined") = false, nb::arg("regions") = "loaded",
          nb::arg("within") = nb::none(), nb::arg("max") = kDefaultMax,
          "String candidates, the Strings panel's: printable ASCII in 1-, 2- and 4-byte units (Ghidra's String Search) and runs in "
          "the ``charsets`` named (Encoded Strings'); with ``pascal``, Pascal strings in place of the ASCII ones (PascalStringSearcher). A "
          "match's ``text`` is the string, ``field`` the type it would be made as, ``value`` its status: 0 defined (only with ``defined``), 1 "
          "not defined, 2 overlapping a defined string, 3 starting inside code or other data. With a ``word_model`` (\"StringModel.sng\", or "
          "a .sng file), each match's ``word`` is Is Word, and ``words_only`` keeps the words. The charsets' strings are Encoded Strings': each "
          "run between NULs in what's undefined (``align_start``, cut short at a reference with ``break_on_ref``), less those with codec "
          "errors or control characters (``exclude_*``), without the ``required_script`` (Java's name, \"HAN\"), with Latin, Common or "
          "other scripts not allowed, or that the word model's trigrams take for invalid (``require_valid``).")
      .def(
          "make_strings",
          [](const PySearchApi& s, nb::handle candidates, int offset, int alignment, bool auto_label, bool alignment_nulls, bool truncate, bool char_array) {
            std::vector<search::Match> chosen;
            for (nb::handle item : candidates) {
              if (!nb::isinstance<PySearchMatch>(item)) throw nb::type_error("make_strings takes strings() matches");
              chosen.push_back(nb::cast<const PySearchMatch&>(item).match);
            }
            changeset::MakeStringOptions options;
            options.offset = offset;
            options.alignment = alignment;
            options.auto_label = auto_label;
            options.alignment_nulls = alignment_nulls;
            options.truncate = truncate;
            options.char_array = char_array;
            return make_changeset(s.view, changeset::make_strings(chosen, char_array ? "Make Char Arrays" : "Make Strings", options));
          },
          nb::arg("candidates"), nb::kw_only(), nb::arg("offset") = 0, nb::arg("alignment") = 1, nb::arg("auto_label") = false, nb::arg("alignment_nulls") = false,
          nb::arg("truncate") = false, nb::arg("char_array") = false,
          "Make String on ``strings()`` matches, as a ChangeSet to look at or ``apply()``: String Search's as MakeStringsTask makes them (from "
          "``offset`` characters on; ``alignment_nulls`` takes in the NULs up to ``alignment``; ``truncate`` cuts one short at what's in its "
          "way, else it's left out; ``auto_label`` labels each; ``char_array`` makes arrays of characters), a charset's as Encoded Strings does, "
          "a ``string`` with that charset setting.")
      .def(
          "address_tables",
          [](const PySearchApi& s, int min_length, int align, int skip, const std::string& regions, nb::handle within, std::size_t max) {
            analysis::TableQuery q;
            q.minimum_length = min_length;
            q.alignment = align;
            q.skip = skip;
            return run(s.view, analysis::find_address_tables(s.view->live(), q, scope_of(s.view, regions, within), max));
          },
          nb::kw_only(), nb::arg("min_length") = 3, nb::arg("align") = 0, nb::arg("skip") = 0, nb::arg("regions") = "loaded", nb::arg("within") = nb::none(),
          nb::arg("max") = kDefaultMax,
          "Runs of at least ``min_length`` pointers into memory, ``skip`` bytes between them: a match is a table, ``value`` its entries, ``to`` its first.")
      .def(
          "charsets",
          [](const PySearchApi& s, nb::handle address, std::optional<int> length, nb::handle charsets) {
            const listing::ListingModel& m = s.view->live();
            const program::Address at = to_address(s.view, address);
            int n = 128;
            if (length) {
              if (*length < 1) throw nb::value_error("length is 1 or more");
              n = std::min(*length, 4096);
            } else if (const auto unit = m.defined_unit(at); unit && unit->first == at && !unit->instruction) {
              n = static_cast<int>(std::min<std::uint64_t>(unit->last.offset - unit->first.offset + 1, 4096));
            }
            const std::vector<std::uint8_t> bytes = m.bytes(at, n);
            const std::vector<std::string> named = charsets.is_none() ? program::charset_names() : names(charsets);
            nb::list out;
            for (const search::CharsetReading& c : search::rank_charsets(bytes, named, m.program().big_endian())) {
              nb::dict d;
              d["charset"] = c.charset;
              d["text"] = c.text;
              d["score"] = c.score;
              d["readable"] = c.readable;
              d["plain"] = c.plain;
              d["script"] = c.script;
              d["words"] = c.words;
              d["own_bytes"] = c.own_bytes;
              d["common"] = c.common;
              d["unreadable"] = c.unreadable;
              nb::list scripts;
              for (const std::string& sc : c.scripts) scripts.append(sc);
              d["scripts"] = scripts;
              out.append(d);
            }
            return out;
          },
          nb::arg("address"), nb::arg("length") = nb::none(), nb::kw_only(), nb::arg("charsets") = nb::none(),
          "The bytes at ``address`` read in each charset, the most readable first, as the charset picker shows them: a dict each, its "
          "``'charset'``, ``'text'``, ``'score'`` (0 to 1) and what that's made of (``'readable'``, ``'plain'``, ``'script'``, ``'words'``, "
          "``'own_bytes'``, ``'common'``), its ``'unreadable'`` characters and the letters' ``'scripts'``. The data item there is read whole "
          "(up to 4096 bytes), else ``length`` bytes (128 if not given); ``charsets`` limits them (all Geryon decodes by default).");
}

}  // namespace geryon::script::detail
