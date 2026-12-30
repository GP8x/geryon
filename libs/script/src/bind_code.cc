// Code units: instructions and their operands, defined data and strings.

#include <algorithm>
#include <filesystem>
#include <functional>
#include <cctype>
#include <optional>
#include <set>
#include <string>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "geryon/program/program_context.hh"
#include "geryon/lang/language.hh"
#include "geryon/program/context_flow.hh"
#include "errors.hh"
#include "geryon/analysis/blocks.hh"
#include "geryon/program/symbols.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/data.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/references.hh"

namespace geryon::script::detail {

namespace {

[[nodiscard]] std::string upper(std::string text) {
  std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
  return text;
}

[[nodiscard]] std::shared_ptr<const program::Instruction> parsed(const ViewPtr& view, const program::Address& address) {
  program::InstructionReader& reader = view->live().instruction_reader();
  const program::InstructionReader::Stored* stored = reader.find(address);
  if (stored == nullptr) raise_error("NotFound", "no instruction starts at " + address_text(address));
  return unwrap(reader.view(*stored));
}

[[nodiscard]] std::shared_ptr<const program::Instruction> parsed(const PyInstruction& i) { return parsed(i.view, i.address); }

[[nodiscard]] std::optional<PyInstruction> instruction_at(const ViewPtr& view, const program::Address& a) {
  return view->live().instruction_reader().find(a) != nullptr ? std::optional(PyInstruction{view, a}) : std::nullopt;
}

[[nodiscard]] const program::DefinedData& data_of(const PyData& d) {
  const auto& all = d.view->live().defined_data();
  const auto it = all.find(d.address);
  if (it == all.end()) raise_error("NotFound", "no data is defined at " + address_text(d.address));
  return it->second;
}

[[nodiscard]] program::StringData string_of(const PyData& d) {
  const listing::ListingModel& model = d.view->live();
  return program::string_data(*d.view->program, model.types(), model.data_settings(), data_of(d));
}

/// Code points as Python text; a UTF-16 string's lone surrogates pass through.
[[nodiscard]] nb::object text_of(const std::u32string& value) {
  std::string utf8;
  for (const char32_t c : value) {
    if (c < 0x80) {
      utf8.push_back(static_cast<char>(c));
    } else if (c < 0x800) {
      utf8.push_back(static_cast<char>(0xc0 | (c >> 6)));
      utf8.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    } else if (c < 0x10000) {
      utf8.push_back(static_cast<char>(0xe0 | (c >> 12)));
      utf8.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
      utf8.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    } else {
      utf8.push_back(static_cast<char>(0xf0 | ((c >> 18) & 0x07)));
      utf8.push_back(static_cast<char>(0x80 | ((c >> 12) & 0x3f)));
      utf8.push_back(static_cast<char>(0x80 | ((c >> 6) & 0x3f)));
      utf8.push_back(static_cast<char>(0x80 | (c & 0x3f)));
    }
  }
  return nb::steal(PyUnicode_DecodeUTF8(utf8.data(), static_cast<Py_ssize_t>(utf8.size()), "surrogatepass"));
}

/// Whether an address is in what the walk covers, moving on to the range that could hold it.
template <class Handle>
[[nodiscard]] bool admits(AddressIterator<Handle>& it, const program::Address& a, std::optional<program::Address>& jump) {
  jump.reset();
  if (it.ranges.empty()) return true;
  while (it.range < it.ranges.size()) {
    const auto& [first, last] = it.ranges[it.range];
    if (a.space != first.space ? a < first : a < first) {
      jump = first;  // not there yet: go on from the range's start
      return false;
    }
    if (a.space == first.space && a <= last) return true;
    ++it.range;
  }
  return false;
}

/// The next of a map's keys that the walk covers: after what it gave last, in its ranges.
template <class Handle, class Map>
[[nodiscard]] std::optional<program::Address> advance(AddressIterator<Handle>& it, const Map& all) {
  auto at = it.last ? all.upper_bound(*it.last) : (it.ranges.empty() ? all.begin() : all.lower_bound(it.ranges.front().first));
  while (at != all.end()) {
    std::optional<program::Address> jump;
    if (admits(it, at->first, jump)) return at->first;
    if (!jump) return std::nullopt;  // past the last range
    at = all.lower_bound(*jump);
  }
  return std::nullopt;
}

[[nodiscard]] PyInstruction next_instruction(AddressIterator<PyInstruction>& it) {
  program::InstructionReader& reader = it.view->live().instruction_reader();
  for (;;) {
    const auto found = advance(it, reader.all());
    if (!found) throw nb::stop_iteration();
    it.last = *found;
    if (it.mnemonic.empty()) return {it.view, *found};
    auto instruction = reader.view(*reader.find(*found));
    if (instruction && upper((*instruction)->mnemonic) == it.mnemonic) return {it.view, *found};
  }
}

[[nodiscard]] PyData next_data(AddressIterator<PyData>& it) {
  for (;;) {
    const auto found = advance(it, it.view->live().defined_data());
    if (!found) throw nb::stop_iteration();
    it.last = *found;
    PyData data{it.view, *found};
    if (!it.strings || string_of(data).has_string_value) return data;
  }
}

[[nodiscard]] std::vector<PyOperand> operands_of(const PyInstruction& i) {
  const auto instruction = parsed(i);
  std::vector<PyOperand> out;
  for (std::size_t n = 0; n < instruction->operands.size(); ++n) {
    PyOperand op{i.view, static_cast<int>(n), instruction->default_operand(n), {}, {}, {}, i.address};
    // The register the operand shows: EAX, where what it writes is all of RAX.
    const std::vector<program::OpObject>& shown = instruction->operands[n];
    if (shown.size() == 1 && shown[0].kind == program::OpObject::Kind::Register && shown[0].reg != nullptr) {
      op.reg = shown[0].reg->name;
    } else if (n < instruction->op_register.size() && instruction->op_register[n] != nullptr) {
      op.reg = instruction->op_register[n]->name;
    }
    if (n < instruction->op_scalar.size() && instruction->op_scalar[n]) op.value = instruction->op_scalar[n]->get();
    if (n < instruction->op_address.size() && instruction->op_address[n]) op.address = *instruction->op_address[n];
    out.push_back(std::move(op));
  }
  return out;
}

}  // namespace

AddressIterator<PyInstruction> function_instructions(const PyFunction& function) {
  const program::Function* f = function.view->live().functions().find(function.id);
  if (f == nullptr) raise_error("NotFound", "the function is gone");
  AddressIterator<PyInstruction> it{function.view, f->body, 0, {}, {}, false};
  std::ranges::sort(it.ranges);
  // An external function has no body: nothing to walk, rather than all of memory.
  if (it.ranges.empty()) it.ranges.push_back({f->entry, f->entry});
  return it;
}

PcodeVariant pcode_variant_named(const std::string& name) {
  if (name == "overrides") return PcodeVariant::Overrides;
  if (name == "sleigh") return PcodeVariant::Sleigh;
  if (name == "decompiler") return PcodeVariant::Decompiler;
  throw nb::value_error(("a p-code variant is \"sleigh\", \"overrides\" or \"decompiler\", not \"" + name + "\"").c_str());
}

std::vector<PyPcodeOp> function_pcode(const PyFunction& function, const std::string& variant) {
  const PcodeVariant which = pcode_variant_named(variant);
  listing::ListingModel& model = function.view->live();
  const program::Function* f = model.functions().find(function.id);
  if (f == nullptr) raise_error("NotFound", "the function is gone");
  auto ranges = f->body;
  std::ranges::sort(ranges);
  std::vector<PyPcodeOp> out;
  const auto& instructions = model.instruction_reader().all();
  for (const auto& [first, last] : ranges) {
    for (auto it = instructions.lower_bound(first); it != instructions.end() && it->first.space == first.space && it->first <= last; ++it) {
      for (PyPcodeOp& op : instruction_pcode(function.view, it->first, which)) out.push_back(std::move(op));
    }
  }
  return out;
}

namespace {

/// The block a handle is of, in a model of the program as it is now.
[[nodiscard]] analysis::CodeBlock block_of(analysis::SimpleBlockModel& blocks, const PyBasicBlock& b) {
  const analysis::CodeBlock* found = blocks.block_at(b.first);
  if (found == nullptr) raise_error("NotFound", "no basic block starts at " + address_text(b.first) + " any more");
  return *found;
}

/// The blocks a block's flows lead to, or come from, that are code: calls aside, which leave
/// the function and come back.
[[nodiscard]] std::vector<PyBasicBlock> neighbors(const PyBasicBlock& b, bool after) {
  analysis::SimpleBlockModel blocks(b.view->live(), true);
  const analysis::CodeBlock block = block_of(blocks, b);
  std::vector<PyBasicBlock> out;
  for (const analysis::BlockFlow& flow : after ? blocks.destinations(block) : blocks.sources(block)) {
    if (program::flow_type_info(flow.type).call) continue;
    const analysis::CodeBlock* other = blocks.first_containing(after ? flow.to : flow.from);
    if (other == nullptr) continue;
    const PyBasicBlock found{b.view, other->first, other->last};
    if (std::ranges::none_of(out, [&](const PyBasicBlock& have) { return have.first == found.first; })) out.push_back(found);
  }
  return out;
}

}  // namespace

std::vector<PyBasicBlock> function_blocks(const PyFunction& function) {
  listing::ListingModel& model = function.view->live();
  const program::Function* f = model.functions().find(function.id);
  if (f == nullptr) raise_error("NotFound", "the function is gone");
  auto ranges = f->body;
  std::ranges::sort(ranges);
  analysis::SimpleBlockModel blocks(model, true);
  std::vector<PyBasicBlock> out;
  const auto& instructions = model.instruction_reader().all();
  for (const auto& [first, last] : ranges) {
    for (auto it = instructions.lower_bound(first); it != instructions.end() && it->first.space == first.space && it->first <= last; ++it) {
      // Past the block the last one found: the next instruction starts another.
      if (!out.empty() && out.back().first.space == it->first.space && it->first <= out.back().last) continue;
      if (const analysis::CodeBlock* block = blocks.first_containing(it->first)) out.push_back({function.view, block->first, block->last});
    }
  }
  return out;
}

std::vector<PyData> function_strings(const PyFunction& function) {
  const listing::ListingModel& model = function.view->live();
  const program::Function* f = model.functions().find(function.id);
  if (f == nullptr) raise_error("NotFound", "the function is gone");
  std::vector<PyData> out;
  std::set<program::Address> seen;
  for (const PyReference& r : references_from(function.view, f->body)) {
    const program::DefinedData* data = model.defined_data_containing(r.to);
    if (data == nullptr || !seen.insert(data->address).second) continue;
    PyData found{function.view, data->address};
    if (string_of(found).has_string_value) out.push_back(found);
  }
  std::ranges::sort(out, [](const PyData& a, const PyData& b) { return a.address < b.address; });
  return out;
}

void bind_code(nb::module_& m) {
  nb::class_<AddressIterator<PyInstruction>>(m, "_InstructionIterator")
      .def("__iter__", [](nb::handle self) { return nb::borrow(self); })
      .def("__next__", [](AddressIterator<PyInstruction>& it) { return next_instruction(it); });
  nb::class_<AddressIterator<PyData>>(m, "_DataIterator")
      .def("__iter__", [](nb::handle self) { return nb::borrow(self); })
      .def("__next__", [](AddressIterator<PyData>& it) { return next_data(it); });

  nb::class_<PyOperand>(m, "Operand",
                        "An operand of an instruction.\n\n"
                        "    >>> insn = p.instructions.at(\"main+4\")       # CALL helper\n"
                        "    >>> op = insn.operands[0]\n"
                        "    >>> op.text, op.address, op.value, op.register\n"
                        "    ('0x401010', Address('00401010'), None, None)")
      .def_prop_ro("index", [](const PyOperand& o) { return o.index; }, "Which operand it is, from 0.")
      .def_prop_ro("text", [](const PyOperand& o) { return o.text; }, "The operand as the instruction's own text has it, before the listing puts names in.")
      .def_prop_ro("register", [](const PyOperand& o) { return o.reg; }, "The register it is, or None.")
      .def_prop_ro("value", [](const PyOperand& o) { return o.value; }, "The number it is, or None.")
      .def_prop_ro(
          "address", [](const PyOperand& o) -> std::optional<PyAddress> { return o.address ? std::optional(PyAddress{o.view, *o.address}) : std::nullopt; },
          "The address it is, or None.")
      .def_prop_rw(
          "equate", [](const PyOperand& o) { return equate_at(o.view, o.at, o.index); },
          [](PyOperand& o, const std::optional<std::string>& name) {
            if (!name) {
              (void)write(o.view, "equate_clear", {{"address", address_field(o.at)}, {"op_index", changeset::Value::integer(o.index)}});
              return;
            }
            if (!o.value) throw nb::value_error("an equate names a number, and this operand isn't one");
            (void)write(o.view, "equate_set",
                        {{"address", address_field(o.at)}, {"op_index", changeset::Value::integer(o.index)}, {"value", changeset::Value::integer(*o.value)}, {"name", text_field(*name)}});
          },
          nb::for_setter(nb::arg("name").none()),
          "The equate shown in place of its number, by name, or None. Setting it shows a name for\n"
          "the number (the equate made if it isn't there, or found if it is: it must stand for\n"
          "this number); None shows the number again.")
      .def("__str__", [](const PyOperand& o) { return o.text; })
      .def("__repr__", [](const PyOperand& o) { return "<Operand " + std::to_string(o.index) + ": " + o.text + ">"; });

  nb::class_<PyInstruction>(m, "Instruction",
                            "An instruction. It is address-like, as its address.\n\n"
                            "    >>> insn = p.instructions.at(\"main+4\")\n"
                            "    >>> insn.text, insn.mnemonic, insn.length, insn.bytes.hex()\n"
                            "    ('CALL helper', 'CALL', 5, 'e807000000')\n"
                            "    >>> insn.flow_type, [r.to for r in insn.refs]\n"
                            "    ('UNCONDITIONAL_CALL', [Address('00401010')])")
      .def_prop_ro("address", [](const PyInstruction& i) { return PyAddress{i.view, i.address}; }, "Where it starts.")
      .def_prop_ro("length", [](const PyInstruction& i) { return parsed(i)->length; }, "Its length in bytes.")
      .def_prop_ro(
          "bytes",
          [](const PyInstruction& i) {
            const std::vector<std::uint8_t> bytes = i.view->live().bytes(i.address, parsed(i)->length);
            return nb::bytes(reinterpret_cast<const char*>(bytes.data()), bytes.size());
          },
          "Its bytes.")
      .def_prop_ro("mnemonic", [](const PyInstruction& i) { return parsed(i)->mnemonic; }, "Its mnemonic: ``'CALL'``.")
      .def_prop_ro(
          "context",
          [](const PyInstruction& i) {
            listing::ListingModel& model = i.view->live();
            nb::dict out;
            const program::Register* base = model.instruction_reader().context_register();
            if (base == nullptr) return out;
            const program::Program& p = model.program();
            program::ContextFlow flow(p, base, model.register_context());
            const program::ContextValue defaults = flow.default_value(i.address);
            for (const program::Register& r : p.registers().all()) {
              if (!r.context || &r == base || &p.registers().base(r) != base) continue;
              const auto v = model.register_context().value(r, i.address);
              out[nb::str(r.name.c_str())] = v ? v->unsigned_value() : program::RegisterValue::of(r, *base, defaults.value).unsigned_value();
            }
            return out;
          },
          "The processor context it was decoded under, field by field (``{\"TMode\": 1, …}``): as the\n"
          "Instruction panel shows it. Empty for a language with no context.")
      .def_prop_ro(
          "mask",
          [](const PyInstruction& i) {
            listing::ListingModel& model = i.view->live();
            auto masks = model.instruction_reader().masks_at(i.address, model.instruction_reader().context_at(i.address));
            if (!masks) raise(masks.error());
            return nb::bytes(reinterpret_cast<const char*>(masks->instruction.data()), masks->instruction.size());
          },
          "The bits that make it this instruction rather than another, operands' left out (Ghidra's\n"
          "Instruction Info's mask), as bytes as long as it is.")
      .def_prop_ro(
          "constructors",
          [](const PyInstruction& i) {
            listing::ListingModel& model = i.view->live();
            program::InstructionReader& reader = model.instruction_reader();
            auto tree = reader.constructors_at(i.address, reader.context_at(i.address));
            if (!tree) raise(tree.error());
            const std::filesystem::path sla_dir = reader.language_description().sla_file.parent_path();
            nb::list out;
            std::function<void(const lang::ConstructorNode&, int)> walk = [&](const lang::ConstructorNode& n, int depth) {
              if (n.constructor < 0) return;
              std::filesystem::path file = n.file;
              if (!file.empty() && file.is_relative()) file = sla_dir / file;
              out.append(nb::make_tuple(nb::str(n.table_name.c_str()), nb::str(file.string().c_str()), n.line, depth));
              for (const lang::ConstructorNode& c : n.operands) walk(c, depth + 1);
            };
            walk(*tree, 0);
            return out;
          },
          "The SLEIGH constructors it's made of, root first: each ``(table, source file, line, depth)``,\n"
          "the file the .slaspec or .sinc that writes it.")
      .def(
          "manual",
          [](const PyInstruction& i) -> nb::object {
            listing::ListingModel& model = i.view->live();
            const std::filesystem::path index = model.instruction_reader().language_description().manual_index;
            if (index.empty()) return nb::none();
            const auto page = lang::manual_page(index, parsed(i)->mnemonic);
            if (!page) return nb::none();
            return nb::make_tuple(nb::str(page->pdf.string().c_str()), nb::str(page->page.c_str()), nb::str(page->description.c_str()));
          },
          "Its processor manual's page, as Processor Manual opens it: ``(pdf, page, description)``, the\n"
          "page empty where no mnemonic matched; None for a language with no manual index. The PDF may\n"
          "not be there: Ghidra ships none.")
      .def_prop_ro("operands", [](const PyInstruction& i) { return operands_of(i); }, "Its operands.")
      .def_prop_ro(
          "text",
          [](const PyInstruction& i) {
            (void)parsed(i);
            return i.view->live().code_unit_text(i.address);
          },
          "The instruction as the listing shows it, names in place of addresses: ``'CALL helper'``.")
      .def_prop_ro("flow_type", [](const PyInstruction& i) { return parsed(i)->flow_type(); }, "How control leaves it, by Ghidra's name: ``'FALL_THROUGH'``, ``'UNCONDITIONAL_CALL'``, ``'TERMINATOR'`` …")
      .def_prop_rw(
          "call_override",
          [](const PyInstruction& i) -> std::optional<std::string> {
            (void)parsed(i);
            // HighFunctionDBUtil.readOverride: a label at the call in its function's "override"
            // namespace, "prt_<address>_<hash>", which names the function definition called
            // there: "dt_<hash>" in /auto_proto.
            const listing::ListingModel& model = i.view->live();
            const program::SymbolTable& symbols = model.symbols();
            const auto& by_address = model.symbols_by_address();
            const auto found = by_address.find(i.address);
            if (found == by_address.end()) return std::nullopt;
            for (const program::Symbol* symbol : found->second) {
              const program::Symbol* space = symbols.find(symbols.parent_namespace(*symbol));
              const std::string name = symbols.name(*symbol);
              const std::size_t cut = name.rfind('_');
              if (space == nullptr || symbols.name(*space) != "override" || !name.starts_with("prt_") || cut == std::string::npos) continue;
              const program::DataTypeRecord* type = model.types().listed_named("/auto_proto/dt_" + name.substr(cut + 1));
              if (type == nullptr) continue;
              // The definition is named for its hash: what's called here says more.
              std::string prototype = model.types().prototype(*type);
              std::string callee = "function";
              for (const PyReference& r : references_from(i.view, i.address)) {
                const program::Function* to = is_call_type(i.view, r.type) ? model.function_at(r.to) : nullptr;
                if (to == nullptr) to = is_call_type(i.view, r.type) ? model.referenced_function(r.to) : nullptr;
                if (to != nullptr && to->symbol != nullptr) callee = symbols.name(*to->symbol);
              }
              const std::string own = model.types().name(type->id);
              if (const std::size_t at = prototype.find(own + "("); at != std::string::npos) prototype.replace(at, own.size(), callee);
              return prototype;
            }
            return std::nullopt;
          },
          [](PyInstruction& i, const std::optional<std::string>& signature) {
            (void)parsed(i);
            const program::Function* function = i.view->live().function_containing(i.address);
            if (function == nullptr) throw nb::value_error("a call's signature is overridden in a function, and this instruction is in none");
            changeset::Value::Object fields{{"entry", address_field(function->entry)}, {"callsite", address_field(i.address)}};
            if (signature) fields.emplace_back("text", text_field(*signature));
            (void)write(i.view, signature ? "call_override" : "call_override_remove", std::move(fields));
          },
          nb::for_setter(nb::arg("signature").none()),
          "The signature the decompiler is told is called here, where it has been overridden, or\n"
          "None. Setting it overrides the signature at this call (Override Signature):\n"
          "``insn.call_override = \"int printf(char *fmt, int n)\"``; None takes the override away.")
      .def_prop_rw(
          "fall_through",
          [](const PyInstruction& i) -> std::optional<PyAddress> {
            (void)parsed(i);
            const auto next = i.view->live().fall_through(i.address);
            return next ? std::optional(PyAddress{i.view, *next}) : std::nullopt;
          },
          [](PyInstruction& i, nb::handle to) {
            (void)parsed(i);
            changeset::Value::Object fields{{"address", address_field(i.address)}};
            if (!to.is_none()) fields.emplace_back("to", address_field(to_address(i.view, to)));
            (void)write(i.view, "fall_through", std::move(fields));
          },
          nb::for_setter(nb::arg("to").none()),
          "The address control falls through to, or None for an instruction that doesn't. Setting\n"
          "it overrides where this one falls through to, or with None says it doesn't fall\n"
          "through at all; ``clear_fall_through_override()`` gives it its own back.")
      .def_prop_ro("fall_through_overridden", [](const PyInstruction& i) { return parsed(i)->fallthrough_overridden(); }, "Whether its fall-through has been overridden.")
      .def(
          "clear_fall_through_override",
          [](PyInstruction& i) {
            (void)parsed(i);
            (void)write(i.view, "fall_through_clear", {{"address", address_field(i.address)}});
          },
          "Takes its fall-through override away: it falls through as its own bytes say.")
      .def_prop_rw(
          "flow_override",
          [](const PyInstruction& i) -> std::optional<std::string> {
            constexpr const char* kNames[] = {nullptr, "branch", "call", "call_return", "return"};
            const int override = parsed(i)->flow_override();
            return override > 0 && override < 5 ? std::optional(std::string(kNames[override])) : std::nullopt;
          },
          [](PyInstruction& i, const std::optional<std::string>& how) {
            (void)parsed(i);
            int override = 0;
            if (how) {
              constexpr const char* kNames[] = {"branch", "call", "call_return", "return"};
              const auto found = std::ranges::find_if(kNames, [&](const char* name) { return *how == name; });
              if (found == std::end(kNames)) throw nb::value_error("a flow override is \"branch\", \"call\", \"call_return\", \"return\" or None");
              override = static_cast<int>(found - std::begin(kNames)) + 1;
            }
            (void)write(i.view, "flow_override", {{"address", address_field(i.address)}, {"override", changeset::Value::integer(override)}});
          },
          nb::for_setter(nb::arg("how").none()),
          "How its flow has been overridden: ``'branch'``, ``'call'``, ``'call_return'``, ``'return'``, or\n"
          "None. It can be set (a jump that is really a call, say), and cleared with None.")
      .def_prop_rw(
          "length_override",
          [](const PyInstruction& i) -> std::optional<int> {
            const auto instruction = parsed(i);
            return instruction->length != instruction->proto_length ? std::optional(instruction->length) : std::nullopt;
          },
          [](PyInstruction& i, const std::optional<int>& length) {
            (void)parsed(i);
            (void)write(i.view, "length_override", {{"address", address_field(i.address)}, {"length", changeset::Value::integer(length.value_or(0))}});
          },
          nb::for_setter(nb::arg("length").none()),
          "The length it has been cut to, where that is less than the instruction's own, or None.\n"
          "Setting it cuts the instruction short, so that what follows inside it can be code\n"
          "too; None gives it its own length back.")
      .def(
          "register_value", [](const PyInstruction& i, const std::string& name) { return register_value_at(i.view, name, i.address); }, nb::arg("register"),
          "The value a register is taken to have here, by its name, or None where nothing says:\n"
          "``insn.register_value(\"TMode\")``.")
      .def_prop_ro(
          "flows",
          [](const PyInstruction& i) {
            (void)parsed(i);
            std::vector<PyAddress> out;
            for (const PyReference& r : references_from(i.view, i.address)) {
              const program::FlowTypeInfo info = program::flow_type_info(i.view->live().ref_type_name(r.type));
              if (info.call || info.jump) out.push_back({i.view, r.to});
            }
            return out;
          },
          "Where it jumps or calls to; where it falls through to is ``fall_through``.")
      .def_prop_ro(
          "refs",
          [](const PyInstruction& i) {
            (void)parsed(i);
            return references_from(i.view, i.address);
          },
          "The references from it.")
      .def_prop_ro(
          "function",
          [](const PyInstruction& i) -> std::optional<PyFunction> {
            const program::Function* f = i.view->live().function_containing(i.address);
            return f != nullptr ? std::optional(PyFunction{i.view, f->id}) : std::nullopt;
          },
          "The function it is in, or None.")
      .def_prop_ro(
          "next",
          [](const PyInstruction& i) -> std::optional<PyInstruction> {
            const auto& all = i.view->live().instruction_reader().all();
            const auto it = all.upper_bound(i.address);
            return it != all.end() ? std::optional(PyInstruction{i.view, it->first}) : std::nullopt;
          },
          "The next instruction by address, or None.")
      .def_prop_ro(
          "previous",
          [](const PyInstruction& i) -> std::optional<PyInstruction> {
            const auto& all = i.view->live().instruction_reader().all();
            auto it = all.lower_bound(i.address);
            if (it == all.begin()) return std::nullopt;
            return PyInstruction{i.view, std::prev(it)->first};
          },
          "The instruction before it by address, or None.")
      .def_prop_rw(
          "comment", [](const PyInstruction& i) { return comment_at(i.view, i.address, 0); },
          [](PyInstruction& i, const std::optional<std::string>& text) {
            (void)parsed(i);
            write_comment(i.view, i.address, 0, text);
          },
          "Its end-of-line comment, or None. It can be set, and None clears it.")
      .def_prop_ro(
          "pcode", [](const PyInstruction& i) { return instruction_pcode(i.view, i.address, PcodeVariant::Overrides); },
          "Its raw p-code, as the listing has it: with what its references and overrides change.")
      .def(
          "pcode_variant",
          [](const PyInstruction& i, const std::string& variant) {
            return instruction_pcode(i.view, i.address, pcode_variant_named(variant));
          },
          nb::arg("variant"),
          "Its raw p-code one of three ways: ``\"sleigh\"`` as the language alone gives it,\n"
          "``\"overrides\"`` as ``pcode`` does, and ``\"decompiler\"`` as a decompile is given it:\n"
          "with the call fixup of a function it calls, or the fixup of a user-defined op, in\n"
          "place of the op that asks for one.")
      .def("__eq__",
           [](const PyInstruction& i, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyInstruction>(other)) return nb::borrow(Py_NotImplemented);
             const PyInstruction& o = nb::cast<const PyInstruction&>(other);
             return nb::bool_(i.view == o.view && i.address == o.address);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyInstruction& i) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(i.view.get()), i.address.offset).ptr()); })
      .def("__str__",
           [](const PyInstruction& i) {
             (void)parsed(i);
             return i.view->live().code_unit_text(i.address);
           })
      .def("__repr__", [](const PyInstruction& i) {
        if (i.view->closed() || i.view->model->instruction_reader().find(i.address) == nullptr) return std::string("<Instruction (gone)>");
        return "<Instruction " + address_text(i.address) + " " + i.view->model->code_unit_text(i.address) + ">";
      });

  nb::class_<PyBasicBlock>(m, "BasicBlock",
                           "A basic block: a run of instructions that is entered at its first and left at its\n"
                           "last, as Ghidra's basic block model divides code. A call doesn't end one. It is\n"
                           "address-like, as where it starts.\n\n"
                           "    >>> for b in fn.blocks:\n"
                           "    ...     print(b.start, b.end, b.flow_type, [s.start for s in b.successors])")
      .def_prop_ro("address", [](const PyBasicBlock& b) { return PyAddress{b.view, b.first}; }, "Where it starts, as ``start``.")
      .def_prop_ro("start", [](const PyBasicBlock& b) { return PyAddress{b.view, b.first}; }, "Its first address.")
      .def_prop_ro("end", [](const PyBasicBlock& b) { return PyAddress{b.view, b.last}; }, "Its last address: the last byte of its last instruction.")
      .def_prop_ro("range", [](const PyBasicBlock& b) { return PyAddressRange{b.view, b.first, b.last}; }, "Its addresses, first to last.")
      .def_prop_ro("size", [](const PyBasicBlock& b) { return b.last.offset - b.first.offset + 1; }, "Its size in bytes.")
      .def_prop_ro(
          "instructions",
          [](const PyBasicBlock& b) {
            std::vector<PyInstruction> out;
            const auto& instructions = b.view->live().instruction_reader().all();
            for (auto it = instructions.lower_bound(b.first); it != instructions.end() && it->first.space == b.first.space && it->first <= b.last; ++it) {
              out.push_back({b.view, it->first});
            }
            return out;
          },
          "Its instructions, in order.")
      .def_prop_ro(
          "flow_type",
          [](const PyBasicBlock& b) {
            analysis::SimpleBlockModel blocks(b.view->live(), true);
            return blocks.flow_type(block_of(blocks, b));
          },
          "How it is left, by Ghidra's name for the flow of its last instruction:\n"
          "``'FALL_THROUGH'``, ``'CONDITIONAL_JUMP'``, ``'UNCONDITIONAL_JUMP'``, ``'TERMINATOR'`` …")
      .def_prop_ro(
          "flows",
          [](const PyBasicBlock& b) {
            analysis::SimpleBlockModel blocks(b.view->live(), true);
            nb::list out;
            for (const analysis::BlockFlow& flow : blocks.destinations(block_of(blocks, b))) out.append(nb::make_tuple(flow.type, PyAddress{b.view, flow.to}));
            return out;
          },
          "Every way out of it, each as its flow type and where it goes: a jump's target, the\n"
          "next address it falls through to, a call's.")
      .def_prop_ro("successors", [](const PyBasicBlock& b) { return neighbors(b, true); },
                   "The blocks control goes to from it: where it jumps and where it falls through.\n"
                   "What it calls isn't among them.")
      .def_prop_ro("predecessors", [](const PyBasicBlock& b) { return neighbors(b, false); }, "The blocks control comes to it from, calls aside.")
      .def_prop_ro(
          "function",
          [](const PyBasicBlock& b) -> std::optional<PyFunction> {
            const program::Function* f = b.view->live().function_containing(b.first);
            return f != nullptr ? std::optional(PyFunction{b.view, f->id}) : std::nullopt;
          },
          "The function it is in, or None.")
      .def("__contains__",
           [](const PyBasicBlock& b, nb::handle value) {
             if (value.is_none()) return false;
             const program::Address a = to_address(b.view, value);
             return a.space == b.first.space && b.first <= a && a <= b.last;
           },
           nb::arg("address").none())
      .def("__eq__",
           [](const PyBasicBlock& b, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyBasicBlock>(other)) return nb::borrow(Py_NotImplemented);
             const PyBasicBlock& o = nb::cast<const PyBasicBlock&>(other);
             return nb::bool_(b.view == o.view && b.first == o.first && b.last == o.last);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyBasicBlock& b) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(b.view.get()), b.first.offset, b.last.offset).ptr()); })
      .def("__repr__", [](const PyBasicBlock& b) { return "<BasicBlock " + address_text(b.first) + "-" + address_text(b.last) + ">"; });

  nb::class_<PyInstructionSet>(m, "InstructionSet",
                               "A program's instructions, in address order.\n\n"
                               "    >>> for insn in p.instructions: print(insn.address, insn)\n"
                               "    >>> for insn in p.instructions(mnemonic=\"SYSCALL\"): ...\n"
                               "    >>> p.instructions.at(0x401004)\n"
                               "    >>> p.instructions.containing(0x401006)")
      .def("__len__", [](const PyInstructionSet& s) { return s.view->live().instruction_reader().all().size(); })
      .def("__iter__", [](const PyInstructionSet& s) {
        (void)s.view->live();
        return AddressIterator<PyInstruction>{s.view, {}, 0, {}, {}, false};
      })
      .def(
          "__call__",
          [](const PyInstructionSet& s, const std::optional<std::string>& mnemonic) {
            (void)s.view->live();
            return AddressIterator<PyInstruction>{s.view, {}, 0, {}, mnemonic ? upper(*mnemonic) : std::string(), false};
          },
          nb::kw_only(), nb::arg("mnemonic") = nb::none(), "The instructions of a mnemonic, whatever its case.")
      .def(
          "at", [](const PyInstructionSet& s, nb::handle address) { return instruction_at(s.view, to_address(s.view, address)); }, nb::arg("address").none(),
          "The instruction that starts at an address, or None.")
      .def(
          "containing",
          [](const PyInstructionSet& s, nb::handle address) -> std::optional<PyInstruction> {
            const auto start = s.view->live().instruction_over(to_address(s.view, address));
            return start ? instruction_at(s.view, *start) : std::nullopt;
          },
          nb::arg("address").none(), "The instruction whose bytes hold an address, or None.");

  nb::class_<PyData>(m, "Data",
                     "A defined data item: bytes given a type. It is address-like, as its address.\n\n"
                     "    >>> d = p.data.at(\"greeting\")\n"
                     "    >>> d.type, d.length, d.text, d.string\n"
                     "    ('string', 6, '\"hello\"', 'hello')")
      .def_prop_ro("address", [](const PyData& d) { return PyAddress{d.view, d.address}; }, "Where it starts.")
      .def_prop_ro("length", [](const PyData& d) { return data_of(d).length; }, "Its length in bytes.")
      .def_prop_ro(
          "type",
          [](const PyData& d) {
            (void)data_of(d);
            return d.view->live().data_type_at(d.address).value_or(std::string());
          },
          "The name of its data type: ``'dword'``, ``'char *'``, ``'Elf64_Ehdr'``.")
      .def_prop_ro(
          "type_path",
          [](const PyData& d) {
            (void)data_of(d);
            return d.view->live().data_type_path_at(d.address).value_or(std::string());
          },
          "Its data type with its category: ``'/ELF/Elf64_Ehdr'``.")
      .def_prop_ro(
          "bytes",
          [](const PyData& d) {
            const std::vector<std::uint8_t> bytes = d.view->live().bytes(d.address, data_of(d).length);
            return nb::bytes(reinterpret_cast<const char*>(bytes.data()), bytes.size());
          },
          "Its bytes, as far as memory there is initialized.")
      .def_prop_ro(
          "text",
          [](const PyData& d) -> std::optional<std::string> {
            const listing::ListingModel& model = d.view->live();
            auto shown = program::value_representation(*d.view->program, model.types(), model.data_settings(), nullptr, data_of(d));
            return shown ? std::optional(*shown) : std::nullopt;
          },
          "Its value as the listing shows it, or None where Geryon can't yet show that type's.")
      .def_prop_ro("data_type", [](const PyData& d) { return data_type_of(d.view, data_of(d).type); }, "Its data type, as one of ``p.types``.")
      .def_prop_rw(
          "format",
          [](const PyData& d) -> std::optional<std::string> {
            constexpr const char* kFormats[] = {"hex", "decimal", "binary", "octal", "char"};
            const listing::ListingModel& model = d.view->live();
            const program::DataSettings::Value* set = model.data_settings().find(model.types(), d.address, data_of(d).type, "format");
            if (set == nullptr || !set->number || *set->number < 0 || *set->number > 4) return std::nullopt;
            return std::string(kFormats[*set->number]);
          },
          [](PyData& d, const std::optional<std::string>& format) {
            (void)data_of(d);
            changeset::Value::Object fields{{"address", address_field(d.address)}};
            if (format) {
              constexpr const char* kFormats[] = {"hex", "decimal", "binary", "octal", "char"};
              const auto found = std::ranges::find_if(kFormats, [&](const char* name) { return *format == name; });
              if (found == std::end(kFormats)) throw nb::value_error("a format is \"hex\", \"decimal\", \"binary\", \"octal\", \"char\" or None");
              fields.emplace_back("format", changeset::Value::integer(found - std::begin(kFormats)));
            }
            (void)write(d.view, "data_format", std::move(fields));
          },
          nb::for_setter(nb::arg("format").none()),
          "How its number is shown: ``'hex'``, ``'decimal'``, ``'binary'``, ``'octal'``, ``'char'``, or None\n"
          "where nothing says. It can be set, and with None left to its type.")
      .def(
          "setting",
          [](const PyData& d, const std::string& name) -> nb::object {
            const listing::ListingModel& model = d.view->live();
            const program::DataSettings::Value* set = model.data_settings().find(model.types(), d.address, data_of(d).type, name);
            if (set == nullptr) return nb::none();
            if (set->number) return nb::int_(*set->number);
            if (set->text) return nb::str(set->text->c_str(), set->text->size());
            return nb::none();
          },
          nb::arg("name"), "One of its settings by Ghidra's name (``\"mutability\"``, ``\"endian\"``, ``\"padding\"`` …): its own, else its type's default; None where neither says.")
      .def(
          "set_setting",
          [](PyData& d, const std::string& name, const std::optional<std::int64_t>& value) {
            (void)data_of(d);
            changeset::Value::Object fields{{"address", address_field(d.address)}, {"name", text_field(name)}};
            if (value) fields.emplace_back("value", changeset::Value::integer(*value));
            (void)write(d.view, "data_setting", std::move(fields));
          },
          nb::arg("name"), nb::arg("value").none(), "Sets one of its settings to a number, or with None takes its own away: ``d.set_setting(\"mutability\", 2)``.")
      .def_prop_ro("is_string", [](const PyData& d) { return string_of(d).has_string_value; }, "Whether it is a string.")
      .def_prop_ro(
          "string",
          [](const PyData& d) -> nb::object {
            const program::StringData s = string_of(d);
            return s.has_string_value && s.value ? text_of(*s.value) : nb::none();
          },
          "A string's text, or None for other data.")
      .def_prop_rw(
          "translation",
          [](const PyData& d) -> std::optional<std::string> {
            const std::string* t = d.view->live().data_settings().translation(d.address);
            return t != nullptr ? std::optional(*t) : std::nullopt;
          },
          [](PyData& d, const std::optional<std::string>& text) {
            if (!string_of(d).has_string_value) throw nb::value_error("only a string has a translation");
            changeset::Value::Object fields{{"address", address_field(d.address)}};
            if (text) fields.emplace_back("translation", text_field(*text));
            (void)write(d.view, "string_translate", std::move(fields));
          },
          nb::for_setter(nb::arg("text").none()),
          "A string's translation (Translate Strings), or None. Setting it shows it in the listing,\n"
          "in » «, and names the string's label from it; None takes it away.\n\n"
          "    >>> d.translation = \"Hello\"")
      .def_prop_rw(
          "show_translation",
          [](const PyData& d) { return string_of(d).show_translated; },
          [](PyData& d, bool shown) {
            if (!string_of(d).has_string_value) throw nb::value_error("only a string has a translation to show");
            (void)write(d.view, "string_translation_shown", {{"address", address_field(d.address)}, {"shown", changeset::Value::boolean(shown)}});
          },
          nb::arg("shown"), "Whether the listing shows the string's translation rather than the string (its \"translated\" setting).")
      .def_prop_ro(
          "pointer",
          [](const PyData& d) -> std::optional<PyAddress> {
            if (!program::is_pointer(d.view->live().types(), data_of(d).type)) return std::nullopt;
            const auto to = d.view->live().pointer_value(d.address);
            return to ? std::optional(PyAddress{d.view, *to}) : std::nullopt;
          },
          "Where a pointer points, or None for other data.")
      .def("__eq__",
           [](const PyData& d, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyData>(other)) return nb::borrow(Py_NotImplemented);
             const PyData& o = nb::cast<const PyData&>(other);
             return nb::bool_(d.view == o.view && d.address == o.address);
           },
           nb::arg("other").none())
      .def("__hash__", [](const PyData& d) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(d.view.get()), d.address.offset, 1).ptr()); })
      .def("__repr__", [](const PyData& d) {
        if (d.view->closed() || !d.view->model->defined_data().contains(d.address)) return std::string("<Data (gone)>");
        return "<Data " + address_text(d.address) + " " + d.view->model->data_type_at(d.address).value_or(std::string("?")) + ">";
      });

  nb::class_<PyDataSet>(m, "DataSet",
                        "A program's defined data, in address order.\n\n"
                        "    >>> for d in p.data: print(d.address, d.type, d.text)\n"
                        "    >>> p.data.at(0x404000)\n"
                        "    >>> p.data.containing(0x404002)")
      .def("__len__", [](const PyDataSet& s) { return s.view->live().defined_data().size(); })
      .def("__iter__", [](const PyDataSet& s) {
        (void)s.view->live();
        return AddressIterator<PyData>{s.view, {}, 0, {}, {}, false};
      })
      .def(
          "create",
          [](const PyDataSet& s, nb::handle address, nb::handle type, const std::optional<std::string>& clear, const std::optional<int>& length) {
            const program::Address a = to_address(s.view, address);
            changeset::Value::Object fields{{"address", address_field(a)}, {"type", text_field(type_text(type))}};
            if (clear) {
              constexpr const char* kModes[] = {"space", "single", "undefined", "default", "all"};
              if (std::ranges::none_of(kModes, [&](const char* known) { return *clear == known; })) {
                throw nb::value_error("clear is \"space\", \"single\", \"undefined\", \"default\" or \"all\"");
              }
              fields.emplace_back("clear", text_field(*clear));
            }
            if (length) fields.emplace_back("length", changeset::Value::integer(*length));
            (void)write(s.view, "create_data", std::move(fields));
            return PyData{s.view, a};
          },
          nb::arg("address").none(), nb::arg("type"), nb::kw_only(), nb::arg("clear") = nb::none(), nb::arg("length") = nb::none(),
          "Applies a data type at an address, by the type's name as C writes it or as one of\n"
          "``p.types``: ``p.data.create(0x404000, \"dword\")``, ``p.data.create(a, \"char *\")``.\n"
          "``length`` is for a type whose length isn't fixed (a string's). ``clear`` says what\n"
          "gives way, as Ghidra's ClearDataMode: ``\"space\"`` nothing but undefined bytes (the\n"
          "same type there stays), ``\"single\"`` the data at the address, ``\"undefined\"`` undefined\n"
          "data in the way, ``\"default\"`` default data in the way, ``\"all\"`` whatever is in the way.")
      .def(
          "replace_component",
          [](const PyDataSet& s, nb::handle address, const std::string& type, const std::optional<std::string>& name, const std::optional<std::string>& comment) {
            changeset::Value::Object fields{{"address", address_field(to_address(s.view, address))}, {"type", text_field(type)}};
            if (name) fields.emplace_back("name", text_field(*name));
            if (comment) fields.emplace_back("comment", text_field(*comment));
            (void)write(s.view, "struct_component_replace", std::move(fields));
          },
          nb::arg("address").none(), nb::arg("type"), nb::arg("name") = nb::none(), nb::kw_only(), nb::arg("comment") = nb::none(),
          "Gives the component of the structure data that holds an address another type as long,\n"
          "in the structure itself, as retyping a field in the listing does.")
      .def(
          "at",
          [](const PyDataSet& s, nb::handle address) -> std::optional<PyData> {
            const program::Address a = to_address(s.view, address);
            return s.view->live().defined_data().contains(a) ? std::optional(PyData{s.view, a}) : std::nullopt;
          },
          nb::arg("address").none(), "The data that starts at an address, or None.")
      .def(
          "containing",
          [](const PyDataSet& s, nb::handle address) -> std::optional<PyData> {
            const program::DefinedData* data = s.view->live().defined_data_containing(to_address(s.view, address));
            return data != nullptr ? std::optional(PyData{s.view, data->address}) : std::nullopt;
          },
          nb::arg("address").none(), "The data whose bytes hold an address, or None.");
}

}  // namespace geryon::script::detail
