// p.patch and p.patches: a patch is one step, with its code read again and a
// record kept; the patches are worked out from the program and joined to their records.

#include <optional>
#include <string>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "errors.hh"
#include "geryon/asm/assembler.hh"
#include "geryon/changeset/offset_table.hh"
#include "geryon/copy/checksums.hh"
#include "geryon/db/database.hh"
#include "geryon/decomp/decomp_settings.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/editor.hh"
#include "geryon/export/export.hh"
#include "geryon/base/paths.hh"
#include "geryon/copy/formats.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/patches.hh"
#include "geryon/search/assembly.hh"
#include "geryon/search/instructions.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"

namespace geryon::script::detail {

namespace {

struct PyPatch {
  ViewPtr view;
  listing::PatchRow row;
};

[[nodiscard]] nb::bytes bytes_of(const std::vector<std::byte>& bytes) { return nb::bytes(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }

[[nodiscard]] changeset::Value hex_field(const std::vector<std::byte>& bytes) {
  changeset::Value::Bytes out;
  out.reserve(bytes.size());
  for (const std::byte b : bytes) out.push_back(static_cast<std::uint8_t>(b));
  return changeset::Value::bytes(std::move(out));
}

void patch(const ViewPtr& view, const program::Address at, const std::vector<std::byte>& bytes, const std::optional<std::string>& note, const std::string& source,
           const std::string& code, bool record) {
  if (bytes.empty()) throw nb::value_error("a patch has bytes");
  if (source != "user" && source != "script" && source != "ai" && source != "analysis") throw nb::value_error("source is 'user', 'script', 'ai' or 'analysis'");
  if (code != "redisassemble" && code != "assembler" && code != "refuse") throw nb::value_error("code is 'redisassemble', 'assembler' or 'refuse'");
  changeset::Value::Object fields{{"address", address_field(at)}, {"hex", hex_field(bytes)}, {"source", changeset::Value::text(source)}, {"code", changeset::Value::text(code)},
                                  {"record", changeset::Value::boolean(record)}};
  if (note && !note->empty()) fields.emplace_back("note", changeset::Value::text(*note));
  (void)write(view, "patch", std::move(fields));
}

/// What Edit Value writes for `text` at `at`: the innermost data holding it, and the bytes.
[[nodiscard]] std::vector<std::uint8_t> value_bytes(const ViewPtr& view, program::Address at, const std::string& text) {
  listing::ListingModel& model = view->live();
  const auto held = model.primitive_path_at(at);
  const auto unit = held ? model.data_unit(held->first, held->second) : std::nullopt;
  if (!unit) throw nb::value_error(("there's no data at " + address_text(at)).c_str());
  auto bytes = program::encode_value(model.program(), model.types(), model.data_settings(), listing::ListingModel::defined_data_of(*unit), text);
  if (!bytes) throw nb::value_error(bytes.error().message.c_str());
  return std::move(*bytes);
}

/// The program's assembler and its setting at `at`; the encodings of `text` there, best first.
[[nodiscard]] std::vector<std::vector<std::uint8_t>> encodings(const ViewPtr& view, program::Address at, const std::string& text) {
  listing::ListingModel& model = view->live();
  auto built = assembler::Assembler::for_language(model.program().language());
  if (!built) raise(built.error());
  const assembler::Assembler& a = **built;
  const assembler::ProgramSetting setting = assembler::program_setting(a, model.program(), model.symbols(), model.register_context(), at.offset, at.space);
  if (!setting.context) throw nb::value_error("the language's default context is ambiguous here");
  auto results = a.resolve(at.offset, text, *setting.context, setting.symbols);
  if (!results) throw nb::value_error((results.error().kind + ": " + (results.error().errors.empty() ? results.error().message : results.error().errors.front())).c_str());
  std::vector<std::vector<std::uint8_t>> out;
  std::vector<std::string> errors;
  for (const assembler::Res& r : assembler::Assembler::choices(*results)) {
    const assembler::PatternBlock ins = r->ins.fill_mask();
    if (!ins.is_full_mask() || !r->ctx.combine(*setting.context)) continue;
    std::vector<std::uint8_t> bytes;
    for (const std::int8_t b : ins.vals()) bytes.push_back(static_cast<std::uint8_t>(b));
    if (std::ranges::find(out, bytes) == out.end()) out.push_back(std::move(bytes));
  }
  if (out.empty()) {
    for (const assembler::Res& r : *results) {
      if (r->is_error() && std::ranges::find(errors, r->error) == errors.end()) errors.push_back(r->error);
    }
    throw nb::value_error(("no encoding for " + text + (errors.empty() ? std::string() : ": " + errors.front())).c_str());
  }
  return out;
}

[[nodiscard]] std::vector<PyPatch> patches_of(const ViewPtr& view, bool recorded, bool unrecorded) {
  listing::PatchQuery q;
  q.recorded = recorded;
  q.unrecorded = unrecorded;
  auto found = listing::find_patches(view->live(), q);
  if (!found) raise(found.error());
  std::vector<PyPatch> out;
  out.reserve(found->rows.size());
  for (listing::PatchRow& row : found->rows) out.push_back({view, std::move(row)});
  return out;
}

}  // namespace

void bind_patches(nb::module_& m) {
  m.def(
      "export_formats",
      [] {
        nb::list out;
        for (const exporting::Format& f : exporting::formats()) {
          nb::dict d;
          d["id"] = std::string(f.id);
          d["name"] = std::string(f.name);
          d["about"] = std::string(f.about);
          d["extension"] = std::string(f.extension);
          d["ghidra_reads"] = f.ghidra_reads;
          d["selection"] = f.selection;
          out.append(d);
        }
        return out;
      },
      "The formats ``p.export()`` writes: each a dict of its id, name, what it's for, its extension,\n"
      "whether Ghidra reads it back, and whether it takes a part of the program.");
  m.def(
      "checksum_algorithms",
      [] {
        nb::list out;
        for (const copy::ChecksumAlgorithm& a : copy::checksum_algorithms()) {
          nb::dict d;
          d["id"] = std::string(a.id);
          d["name"] = std::string(a.name);
          d["ghidra"] = a.ghidra;
          d["sum"] = a.sum;
          out.append(d);
        }
        return out;
      },
      "The checksums ``p.memory.checksum()`` makes: each a dict of its id, name, whether it's one of\n"
      "Ghidra's Generate Checksum algorithms, and whether it's a sum (a number) or a digest.");
  m.def(
      "copy_formats",
      [] {
        nb::list out;
        for (const copy::Format& f : copy::formats()) {
          nb::dict d;
          d["id"] = std::string(f.id);
          d["name"] = std::string(f.name);
          d["group"] = std::string(f.group);
          d["ghidra"] = f.ghidra;
          out.append(d);
        }
        return out;
      },
      "Copy As's formats, as ``p.copy_as()`` takes them: each a dict of its id, name, group\n"
      "(Bytes, Addresses, Code) and whether it's one of Ghidra's Copy Special formats.");
  nb::class_<PyPatch>(m, "Patch",
                      "A patch: bytes that aren't what the file had, or what a record says was there before.\n"
                      "``p.patches`` lists them; ``revert()`` puts the bytes back.")
      .def_prop_ro("address", [](const PyPatch& p) { return PyAddress{p.view, p.row.address}; }, "Its first byte.")
      .def_prop_ro("length", [](const PyPatch& p) { return p.row.length; }, "How many bytes it covers.")
      .def_prop_ro("file_offset", [](const PyPatch& p) { return p.row.file_offset; }, "Where its first byte is in the file the program came from; None where it isn't in file bytes.")
      .def_prop_ro("file", [](const PyPatch& p) -> std::optional<std::string> {
        if (p.row.file.empty()) return std::nullopt;
        return p.row.file;
      }, "The name of that file.")
      .def_prop_ro("original", [](const PyPatch& p) { return bytes_of(p.row.original); }, "What was there before: its record's previous bytes, else the file's.")
      .def_prop_ro("current", [](const PyPatch& p) { return bytes_of(p.row.current); }, "What's there now.")
      .def_prop_ro("recorded", [](const PyPatch& p) { return p.row.record.has_value(); },
                   "Whether a record explains it; a change made by Ghidra, a loader or an analyzer has none.")
      .def_prop_ro("source", [](const PyPatch& p) -> std::optional<std::string> {
        if (!p.row.record) return std::nullopt;
        return p.row.record->source;
      }, "Who made it: ``'user'``, ``'script'``, ``'ai'`` or ``'analysis'``; None where unrecorded.")
      .def_prop_rw(
          "note",
          [](const PyPatch& p) -> std::optional<std::string> {
            if (!p.row.record) return std::nullopt;
            return p.row.record->note;
          },
          [](PyPatch& p, const std::string& note) {
            if (!p.row.record) raise_error("Error", "a patch no record explains has no note: patch it again with p.patch() to record it");
            program::ProvenanceRecord record = *p.row.record;
            record.note = note;
            (void)write(p.view, "provenance_set",
                        {{"address", address_field(p.row.address)}, {"about", changeset::Value::text(std::string(program::kAboutPatch))}, {"record", changeset::Value::text(record.to_json())}});
            p.row.record = std::move(record);
          },
          "Why it was made, as its record keeps it. Setting it keeps the new note in the record.")
      .def_prop_ro("time", [](const PyPatch& p) -> std::optional<std::string> {
        if (!p.row.record || p.row.record->time.empty()) return std::nullopt;
        return p.row.record->time;
      }, "When it was made (UTC, ISO 8601); None where unrecorded.")
      .def_prop_ro("changed_since", [](const PyPatch& p) { return p.row.changed_since; }, "Whether its bytes have changed since its record was made.")
      .def(
          "revert",
          [](const PyPatch& p) {
            if (p.row.original.size() != p.row.length) raise_error("Error", "there's nothing known to put back at " + program::ghidra_address_string(p.row.address));
            // A recorded patch written back drops its record; an unrecorded one makes none.
            patch(p.view, p.row.address, p.row.original, std::nullopt, "script", "redisassemble", p.row.record.has_value());
          },
          "Puts the original bytes back, one step, the code there read again; its record goes.")
      .def("__repr__", [](const PyPatch& p) {
        std::string text = "<Patch " + program::ghidra_address_string(p.row.address) + " " + program::hex_bytes(p.row.original) + " -> " + program::hex_bytes(p.row.current);
        if (!p.row.record) text += " unrecorded";
        return text + ">";
      });
}

void bind_program_patches(nb::class_<PyProgram>& program) {
  program
      .def(
          "patch",
          [](const PyProgram& p, nb::handle address, nb::bytes data, std::optional<std::string> note, const std::string& source, const std::string& code, bool record) {
            const auto* raw = reinterpret_cast<const std::byte*>(data.c_str());
            patch(p.view, to_address(p.view, address), std::vector<std::byte>(raw, raw + data.size()), note, source, code, record);
          },
          nb::arg("address").none(), nb::arg("data"), nb::kw_only(), nb::arg("note") = nb::none(), nb::arg("source") = "script", nb::arg("code") = "redisassemble",
          nb::arg("record") = true,
          "Patches bytes, one step: the instructions they touch are cleared and disassembled\n"
          "again, on past the patch until the code meets an instruction boundary; data stays, with the\n"
          "new bytes. ``code='assembler'`` clears and disassembles within the bytes alone, as Ghidra's\n"
          "assembler does; ``code='refuse'`` refuses over code, as ``p.memory.write`` does. The patch\n"
          "is recorded with its note unless ``record`` is False.\n\n"
          "    >>> p.patch(0x401000, b\"\\x90\\x90\", note=\"skip the license check\")")
      .def(
          "assemble",
          [](const PyProgram& p, nb::handle address, const std::string& text, bool wildcards) {
            nb::list out;
            const program::Address at = to_address(p.view, address);
            if (wildcards) {
              search::AssemblyQuery q;
              q.lines = {text};
              q.at = at;
              auto got = search::assemble_lines(p.view->live(), q);
              if (!got) throw nb::value_error(got.error().message.c_str());
              for (const search::LineEncoding& e : got->front()) {
                nb::dict d;
                d["bytes"] = nb::bytes(reinterpret_cast<const char*>(e.pattern.value.data()), e.pattern.value.size());
                d["mask"] = nb::bytes(reinterpret_cast<const char*>(e.pattern.mask.data()), e.pattern.mask.size());
                d["pattern"] = e.pattern.text();
                d["yara"] = search::yara_string(e.pattern);
                nb::dict chosen;
                for (const auto& [name, value] : e.choices) chosen[name.c_str()] = value;
                d["wildcards"] = chosen;
                out.append(d);
              }
              return out;
            }
            for (const std::vector<std::uint8_t>& e : encodings(p.view, at, text)) {
              out.append(nb::bytes(reinterpret_cast<const char*>(e.data()), e.size()));
            }
            return out;
          },
          nb::arg("address").none(), nb::arg("text"), nb::kw_only(), nb::arg("wildcards") = false,
          "The encodings of a line of assembly at an address, best first, as Ghidra's assembler finds\n"
          "them (the program's context there, its labels and equates). Raises ValueError with\n"
          "the reason when there are none. ``wildcards``: the line has wildcards in backticks, as\n"
          "``p.search.assembly`` takes them, and each encoding (in any context) is a dict: its\n"
          "``'bytes'`` and ``'mask'``, its ``'pattern'`` as ``p.search.bytes`` takes it, its ``'yara'``\n"
          "string, and its ``'wildcards'``' values where chosen.\n\n"
          "    >>> p.assemble(0x401000, \"MOV EAX,0x1\")\n"
          "    [b'\\xb8\\x01\\x00\\x00\\x00', b'\\xc7\\xc0\\x01\\x00\\x00\\x00']\n"
          "    >>> p.assemble(0x401000, \"PUSH `Q1/R.P`\", wildcards=True)[0]['wildcards']\n"
          "    {'Q1': 'RBP'}")
      .def(
          "patch_instruction",
          [](const PyProgram& p, nb::handle address, const std::string& text, int choice, std::optional<std::string> note) {
            const program::Address at = to_address(p.view, address);
            const std::vector<std::vector<std::uint8_t>> all = encodings(p.view, at, text);
            if (choice < 0 || static_cast<std::size_t>(choice) >= all.size()) throw nb::index_error("no such encoding");
            const std::vector<std::uint8_t>& chosen = all[static_cast<std::size_t>(choice)];
            std::vector<std::byte> bytes;
            for (const std::uint8_t b : chosen) bytes.push_back(static_cast<std::byte>(b));
            patch(p.view, at, bytes, note ? note : std::optional<std::string>("Assembled: " + text), "script", "assembler", true);
            return nb::bytes(reinterpret_cast<const char*>(chosen.data()), chosen.size());
          },
          nb::arg("address").none(), nb::arg("text"), nb::kw_only(), nb::arg("choice") = 0, nb::arg("note") = nb::none(),
          "Assembles a line and patches it in, one step, as Ghidra's Patch Instruction does:\n"
          "what the bytes overlap is cleared, the bytes written and disassembled within them, and the\n"
          "patch recorded with the line. ``choice`` picks another of ``p.assemble``'s encodings. Gives\n"
          "the bytes.\n\n"
          "    >>> p.patch_instruction(0x401000, \"NOP\")")
      .def(
          "encode_value",
          [](const PyProgram& p, nb::handle address, const std::string& text) {
            const std::vector<std::uint8_t> bytes = value_bytes(p.view, to_address(p.view, address), text);
            return nb::bytes(reinterpret_cast<const char*>(bytes.data()), bytes.size());
          },
          nb::arg("address").none(), nb::arg("text"),
          "The bytes a value's text stands for, for the data at an address (the innermost member holding\n"
          "it), as Ghidra's Patch Data reads it: an integer in the format it's shown in (2Ah, 42,\n"
          "101010b, 52o, or a char as 'A'), a float, a char or a string as the listing shows them. Raises\n"
          "ValueError with why when the text doesn't stand for a value of the type.\n\n"
          "    >>> p.encode_value(0x404010, \"2Ah\")\n"
          "    b'*\\x00\\x00\\x00'")
      .def(
          "edit_value",
          [](const PyProgram& p, nb::handle address, const std::string& text, std::optional<std::string> note) {
            const program::Address at = to_address(p.view, address);
            const std::vector<std::uint8_t> bytes = value_bytes(p.view, at, text);
            changeset::Value::Object fields{{"address", address_field(at)}, {"text", changeset::Value::text(text)}, {"source", changeset::Value::text("script")}};
            if (note && !note->empty()) fields.emplace_back("note", changeset::Value::text(*note));
            (void)write(p.view, "value_set", std::move(fields));
            return nb::bytes(reinterpret_cast<const char*>(bytes.data()), bytes.size());
          },
          nb::arg("address").none(), nb::arg("text"), nb::kw_only(), nb::arg("note") = nb::none(),
          "Writes a value over the data at an address, one step, as Ghidra's Patch Data does:\n"
          "``p.encode_value``'s bytes, recorded as a patch with the text. A string that changes length\n"
          "clears what it overlaps and is made again over its new bytes; inside a structure or array a\n"
          "value keeps its length. Gives the bytes.\n\n"
          "    >>> p.edit_value(0x404020, '\"hello\"')")
      .def(
          "copy_as",
          [](const PyProgram& p, const std::string& format, nb::handle within, std::optional<std::vector<std::string>> mask) {
            copy::What what;
            if (nb::isinstance<nb::int_>(within) || nb::isinstance<nb::str>(within) || nb::isinstance<PyAddress>(within)) {
              what.cursor = to_address(p.view, within);  // the cursor: its code unit's bytes
            } else if (!within.is_none()) {
              std::optional<program::AddressSet> set = addresses_within(p.view, within);
              if (!set || set->empty()) throw nb::value_error("within is an address, a range, a set or a block");
              // One address is the cursor: its code unit's bytes, its own offsets.
              if (set->ranges().size() == 1 && set->first() == set->last()) {
                what.cursor = set->first();
              } else {
                what.selection = std::move(*set);
                what.cursor = what.selection.first();
              }
            }
            if (mask) what.mask = *mask;
            auto text = copy::copy_as(p.view->live(), format, what);
            if (!text) raise(text.error());
            return *text;
          },
          nb::arg("format"), nb::arg("within").none(), nb::kw_only(), nb::arg("mask") = nb::none(),
          "What Copy As copies, as text: ``p.copy_as(\"python_bytes\", (0x401000, 0x40100f))``.\n"
          "``within`` is an address (its code unit, for bytes), a range, a set or a block;\n"
          "``gy.copy_formats()`` lists the formats. ``mask`` is what the yara and pattern formats\n"
          "mask: operands, scalars, addresses, data (addresses by default).")
      .def(
          "export",
          [](const PyProgram& p, const std::string& path, const std::string& format, nb::handle within, nb::kwargs options) {
            exporting::Source source;
            source.program = p.view->program.get();
            source.model = &p.view->live();
            const ViewPtr view = p.view;
            const std::filesystem::path scratch = paths::user_cache_dir() / "export" / (p.view->program->name() + "-script.gbf");
            source.buffer_file = [view, scratch]() -> Result<std::filesystem::path> {
              // A program the script opened and changed: its latest commit; else what's saved.
              if (view->editor != nullptr) {
                std::error_code ec;
                std::filesystem::create_directories(scratch.parent_path(), ec);
                if (auto r = view->editor->writer().save_copy(scratch); !r) return std::unexpected(r.error());
                return scratch;
              }
              if (!view->item_dir.empty()) return db::current_buffer_file(view->item_dir);
              return fail(Errc::Unsupported, "The application's own program is exported from its window (Export Program)");
            };
            // C: the run's decompilers, each function's settings as p.decompile takes them,
            // and the editor the types are written through.
            source.decompiler = [view] { return view->decompiler(); };
            source.decompile_setup = [view](const program::Function& f) -> std::shared_ptr<const decomp::DecompileSetup> {
              auto store = view->settings_store();
              if (!store) return nullptr;
              const settings::Context own = view->scopes.of(f.entry);
              auto setup = std::make_shared<decomp::DecompileSetup>();
              setup->options = decomp::decompile_options(**store, (*store)->has_layers(settings::Scope::Function, own.function) ? own : view->scopes.context);
              return setup;
            };
            source.editor = [view] { return view->reading_editor(); };
            exporting::Request request;
            request.format = format;
            request.out = path;
            if (!within.is_none()) {
              std::optional<program::AddressSet> set = addresses_within(p.view, within);
              if (!set) throw nb::value_error("within is a range, a set, a block or a function");
              request.within = std::move(set);
            }
            for (const auto& [k, v] : options) {
              const std::string key = nb::cast<std::string>(k);
              if (nb::isinstance<nb::bool_>(v)) {
                request.options[key] = nb::cast<bool>(v) ? "true" : "false";
              } else {
                request.options[key] = nb::cast<std::string>(nb::str(v));
              }
            }
            auto done = exporting::run(source, request);
            std::error_code ec;
            std::filesystem::remove(scratch, ec);
            if (!done) raise(done.error());
            nb::list notes;
            for (const std::string& n : done->notes) notes.append(n);
            return notes;
          },
          nb::arg("path"), nb::arg("format"), nb::arg("within").none() = nb::none(), nb::arg("options"),
          "Writes the program, or part of it, in an export format (``gy.export_formats()``): ``gzf``,\n"
          "``original``, ``raw``, ``ihex``, ``srec``, ``xml``, the listing as it shows as ``text`` or\n"
          "``html``, and every function decompiled as ``c`` (a .h beside the .c). Options are the\n"
          "format's (``modified=False``, ``record_size=32``, ``links=False``, ``skip_library=True``).\n"
          "Gives what the export said (a patch lost at a relocation, functions that failed).\n\n"
          "    >>> p.export(\"/tmp/fixed.bin\", \"original\")\n"
          "    >>> p.export(\"/tmp/prog.c\", \"c\", comment_style=\"cplusplus\")")
      .def(
          "offset_table",
          [](const PyProgram& p, nb::handle within, int size, nb::handle base, bool is_signed, std::int64_t scale, bool disassemble) {
            changeset::OffsetTableQuery q;
            std::optional<program::AddressSet> set = addresses_within(p.view, within);
            if (!set || set->empty()) throw nb::value_error("within is the table: a range, a set or a block");
            q.within = std::move(*set);
            q.size = size;
            q.is_signed = is_signed;
            q.scale = scale;
            q.disassemble_targets = disassemble;
            if (base.is_none()) {
              q.base = q.within.first();
            } else if (nb::isinstance<nb::str>(base) && nb::cast<std::string>(base) == "entry") {
              q.base_kind = changeset::OffsetTableQuery::Base::Entry;
            } else if (nb::isinstance<nb::str>(base) && nb::cast<std::string>(base) == "image_base") {
              q.base_kind = changeset::OffsetTableQuery::Base::ImageBase;
            } else {
              q.base = to_address(p.view, base);
            }
            auto made = changeset::offset_table_changeset(p.view->live(), q);
            if (!made) raise(made.error());
            return make_changeset(p.view, std::move(*made));
          },
          nb::arg("within"), nb::kw_only(), nb::arg("size") = 4, nb::arg("base").none() = nb::none(), nb::arg("signed") = true, nb::arg("scale") = 1,
          nb::arg("disassemble") = false,
          "Create Offset References as a ChangeSet to apply: the table's entries made data of ``size``\n"
          "bytes, each pointing to ``base`` + its value (times ``scale``). ``base`` is an address (the\n"
          "table's start if none), ``\"entry\"`` for each entry's own address, or ``\"image_base\"``.\n\n"
          "    >>> p.offset_table((0x402000, 0x40201f), base=0x401000).apply()")
      .def_prop_ro(
          "patches", [](const PyProgram& p) { return patches_of(p.view, true, true); },
          "Its patches, in address order: each file's bytes against what it had, less applied\n"
          "relocations, each joined to the record that explains it, and recorded patches elsewhere.")
      .def(
          "find_patches", [](const PyProgram& p, bool recorded, bool unrecorded) { return patches_of(p.view, recorded, unrecorded); }, nb::kw_only(),
          nb::arg("recorded") = true, nb::arg("unrecorded") = true, "The patches, only those with a record or only those without.");
}

}  // namespace geryon::script::detail
