#include "geryon/decomp/decompiler.hh"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <optional>
#include <tuple>

#include "geryon/decomp/specs.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/data.hh"
#include "geryon/program/prototype.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "geryon/decomp/computed.hh"
#include "debug_dump.hh"
#include "dynamic_hash.hh"
#include "geryon/program/markup.hh"
#include "geryon/decomp/inject.hh"
#include "type_encoder.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/program_context.hh"

namespace geryon::decomp {

Decompiler::Decompiler(const listing::ListingModel& model) : model_(model), ids_(model.program().profile()) {}

Decompiler::~Decompiler() = default;

namespace {

/// RefType.isFlow, by the type's name.
bool is_flow_reference(std::string_view type) {
  static constexpr std::array<std::string_view, 7> kFlows = {"CALL", "JUMP", "FLOW", "THUNK", "FALL_THROUGH", "TERMINATOR", "INDIRECTION"};
  return std::ranges::any_of(kFlows, [&](std::string_view flow) { return type.contains(flow); });
}

/// EquateSymbol.getFormatStringValue.
int format_value(std::string_view name) {
  static constexpr std::array<std::string_view, 7> kNames = {"hex", "dec", "oct", "bin", "char", "float", "double"};
  auto it = std::ranges::find(kNames, name);
  return it != kNames.end() ? static_cast<int>(it - kNames.begin()) + 1 : 0;
}

/// HighFunction.grabOverrides, for every function at once.
void read_overrides(const listing::ListingModel& model, DecompilerShared& out) {
  const program::SymbolTable& symbols = model.symbols();
  const compat::Profile& profile = model.program().profile();
  const auto label = compat::Profile::lookup(profile.symbol_types, "LABEL");
  std::map<std::int64_t, std::int64_t> function_of;  // of each "override" namespace
  auto it = out.names.find("override");
  if (it == out.names.end()) return;
  for (const program::Symbol* s : it->second) {
    if (const std::int64_t parent = symbols.parent_namespace(*s); parent != 0) function_of[s->id] = parent;
  }
  std::map<std::string, std::int64_t, std::less<>> auto_protos;
  for (const program::DataTypeRecord& t : model.types().all()) {
    if (t.name.starts_with("dt_") && model.types().category_path(t.category) == "/auto_proto") auto_protos.emplace(t.name, t.id);
  }
  std::map<std::int64_t, const program::Symbol*> tables;
  for (const program::Symbol& s : symbols.all()) {
    auto owner = function_of.find(symbols.parent_namespace(s));
    if (owner == function_of.end()) continue;
    const std::string name = symbols.name(s);
    if (name.starts_with("jmp")) {
      tables.emplace(s.id, &s);
    } else if (name.starts_with("prt") && label && s.type == *label) {
      // DataTypeSymbol.readSymbol: the signature's name ends the label's.
      const std::size_t last = name.rfind('_');
      if (last == std::string::npos) continue;
      auto type = auto_protos.find("dt_" + name.substr(last + 1));
      if (type != auto_protos.end()) out.overrides[owner->second].prototypes.emplace_back(s.address, type->second);
    }
  }
  // JumpTable.readOverride.
  std::map<std::int64_t, std::vector<const program::Symbol*>> table_symbols;
  for (const program::Symbol& s : symbols.all()) {
    const std::int64_t parent = symbols.parent_namespace(s);
    if (tables.contains(parent)) table_symbols[parent].push_back(&s);
  }
  for (const auto& [id, table] : tables) {
    DecompilerShared::JumpTable jump;
    std::optional<program::Address> branch;
    for (const program::Symbol* s : table_symbols[id]) {
      if (!label || s->type != *label) continue;
      const std::string name = symbols.name(*s);
      if (name == "switch") {
        branch = s->address;
      } else if (name.starts_with("case")) {
        jump.destinations.push_back(s->address);
      } else if (name.starts_with("format")) {
        branch = s->address;
        jump.format = format_value(std::string_view(name).substr(std::min<std::size_t>(7, name.size())));
      }
    }
    if (!branch || (jump.destinations.empty() && jump.format == 0)) continue;
    jump.branch = *branch;
    out.overrides[function_of.at(symbols.parent_namespace(*table))].jump_tables.push_back(std::move(jump));
  }
}

}  // namespace

Result<std::shared_ptr<const DecompilerShared>> Decompiler::share(const listing::ListingModel& model) {
  auto out = std::make_shared<DecompilerShared>();
  auto comments = model.program().comments();
  if (!comments) return std::unexpected(comments.error());
  out->comments = std::move(*comments);
  std::ranges::stable_sort(out->comments, {}, &program::Comment::address);
  const program::SymbolTable& symbols = model.symbols();
  for (const program::Symbol& s : symbols.all()) out->names[symbols.name(s)].push_back(&s);
  read_overrides(model, *out);
  auto equates = model.program().equates();
  if (!equates) return std::unexpected(equates.error());
  out->equates = std::move(*equates);
  std::vector<std::tuple<program::Address, std::int64_t, std::size_t>> uses;
  for (std::size_t i = 0; i < out->equates.size(); ++i) {
    for (const program::EquateRef& r : out->equates[i].refs) uses.emplace_back(r.address, r.key, i);
  }
  std::sort(uses.begin(), uses.end());
  for (const auto& [address, key, equate] : uses) out->equates_at[address].push_back(equate);
  auto properties = model.program().property_values();
  if (!properties) return std::unexpected(properties.error());
  for (const program::PropertyValue& p : *properties) {
    if (p.map == "StackDepthChange") out->stack_depth_changes[p.address] = static_cast<int>(p.number);
  }
  return out;
}

Result<std::unique_ptr<Decompiler>> Decompiler::open(const listing::ListingModel& model, Options options, std::shared_ptr<const DecompilerShared> shared) {
  std::unique_ptr<Decompiler> out(new Decompiler(model));
  out->options_ = std::move(options);
  if (shared == nullptr) {
    auto made = share(model);
    if (!made) return std::unexpected(made.error());
    shared = std::move(*made);
  }
  out->shared_ = std::move(shared);
  // The listing's instruction tables, read with a translator of its own: not the program read again.
  auto reader = program::InstructionReader::sharing(model.instruction_reader());
  if (!reader) return std::unexpected(reader.error());
  out->instructions_ = std::make_unique<program::InstructionReader>(std::move(*reader));
  out->instructions_->hold_pcode(out->options_.hold_pcode);
  out->pseudo_ = std::make_unique<program::PseudoDisassembler>(model.program(), *out->instructions_, model.register_context());
  out->type_encoder_ = std::make_unique<TypeEncoder>(model.program().profile(), model.types(), model.functions(), java_output(model.program()));
  if (auto r = out->read_volatile(); !r) return std::unexpected(r.error());
  if (auto r = out->configure(); !r) return std::unexpected(r.error());
  return out;
}

Result<void> Decompiler::read_volatile() {
  // SleighLanguage: its volatile ranges and registers, then what the default symbols say.
  const program::Program& program = model_.program();
  auto spec = lang::read_processor_spec(program.language().processor_spec);
  if (!spec) return std::unexpected(spec.error());
  const program::AddressFactory& spaces = program.addresses();
  for (const lang::ProcessorSpecInfo::VolatileRange& r : spec->volatile_ranges) {
    if (const program::AddressSpace* space = spaces.find(r.space)) volatile_.add({space, r.first}, {space, r.last});
  }
  for (const std::string& name : spec->volatile_registers) {
    if (const program::Register* reg = program.registers().find(name)) volatile_.add({reg->space, reg->offset}, {reg->space, reg->offset + static_cast<std::uint64_t>(reg->num_bytes) - 1});
  }
  std::optional<program::Address> next;
  for (const lang::ProcessorSpecInfo::VolatileSymbol& symbol : spec->default_symbols) {
    std::optional<program::Address> at = next;
    if (symbol.address != "next") {
      const std::size_t colon = symbol.address.find(':');
      const program::AddressSpace* space = colon != std::string::npos ? spaces.find(symbol.address.substr(0, colon)) : spaces.default_space();
      if (space == nullptr) continue;
      at = program::Address{space, std::stoull(symbol.address.substr(colon == std::string::npos ? 0 : colon + 1), nullptr, 16)};
    }
    if (!at) continue;
    const int size = std::max(symbol.size, 1);
    const program::Address last{at->space, at->offset + static_cast<std::uint64_t>(size) - 1};
    if (symbol.marked) (*symbol.marked ? volatile_ : not_volatile_).add(*at, last);
    next = program::Address{at->space, at->offset + static_cast<std::uint64_t>(size)};
  }
  return {};
}

Result<void> Decompiler::configure() {
  const program::Program& program = model_.program();
  std::call_once(shared_->specs_once, [&] {
    auto specs = program_specs(program, model_.types(), instructions_->sleigh());
    if (specs) {
      shared_->specs = std::move(*specs);
    } else {
      shared_->specs_error = specs.error();
    }
  });
  if (shared_->specs_error) return std::unexpected(*shared_->specs_error);
  const Specs& specs = *shared_->specs;
  auto process = Process::start(options_.binary, ids_, program.addresses(), options_.confinement);
  if (!process) return std::unexpected(process.error());
  {
    const std::lock_guard<std::mutex> lock(process_mutex_);
    process_ = std::move(*process);
  }
  process_->set_queries(this);
  process_->set_max_output(options_.max_output);
  ++starts_;
  applied_.clear();
  registered_.reset();
  if (auto r = process_->register_program(specs.pspec, specs.cspec, specs.tspec, specs.core_types); !r) return r;
  registered_ = specs;
  sends_tree_ = sends_code_ = true;
  style_ = "decompile";
  sends_jump_loads_ = false;
  std::call_once(shared_->probe_once, [&] {
    probe_options();
    shared_->probed = true;
  });
  return apply({options_.options, options_.syntax_tree, {}, false});
}

Result<void> Decompiler::follow(const std::vector<std::shared_ptr<const db::Changes>>& changes, std::shared_ptr<const DecompilerShared> shared) {
  // The instructions are the listing's, which has taken the changes in: what's been parsed of what
  // they touch is forgotten, or all of it, the listing's tables taken again (it can't take in
  // "everything").
  if (std::ranges::any_of(changes, [](const auto& c) { return c->everything; })) {
    auto reader = program::InstructionReader::sharing(model_.instruction_reader());
    if (!reader) return std::unexpected(reader.error());
    *instructions_ = std::move(*reader);  // the pseudo-disassembler holds this reader
    instructions_->hold_pcode(options_.hold_pcode);
  } else {
    for (const auto& c : changes) instructions_->apply(*c);
  }
  type_encoder_ = std::make_unique<TypeEncoder>(model_.program().profile(), model_.types(), model_.functions(), java_output(model_.program()));
  // What the installed decompiler is (the self-test's answer) hasn't changed.
  const std::shared_ptr<const DecompilerShared> before = std::move(shared_);
  shared_ = std::move(shared);
  if (before != nullptr && before->probed) {
    std::call_once(shared_->probe_once, [&] {
      shared_->rejected_options = before->rejected_options;
      shared_->probed = true;
    });
  }
  // The process is kept while it's registered as the program is now.
  if (registered_) {
    std::call_once(shared_->specs_once, [&] {
      auto specs = program_specs(model_.program(), model_.types(), instructions_->sleigh());
      if (specs) {
        shared_->specs = std::move(*specs);
      } else {
        shared_->specs_error = specs.error();
      }
    });
    const bool same = !shared_->specs_error && shared_->specs && shared_->specs->pspec == registered_->pspec && shared_->specs->cspec == registered_->cspec &&
                      shared_->specs->tspec == registered_->tspec && shared_->specs->core_types == registered_->core_types;
    if (!same) {
      const std::lock_guard<std::mutex> lock(process_mutex_);
      process_.reset();
      registered_.reset();
      applied_.clear();
      // A compiler spec's injections may be what changed.
      computed_.reset();
      injects_.reset();
    }
  }
  return {};
}

bool Decompiler::alive() {
  const std::lock_guard<std::mutex> lock(process_mutex_);
  return !stopped_ && process_ != nullptr && process_->alive();
}

void Decompiler::probe_options() {
  // setOptions throws for an option it doesn't have, so each is tried alone. Any other
  // refusal is about the empty value, which says that it has it. A rule it can't find says
  // nothing here: decompiler-catalog.py looks for those in the binary.
  for (const compat::DecompilerOption& option : model_.program().profile().decompiler_options) {
    Encoder list(ids_);
    list.open("optionslist");
    list.open(option.name);
    list.string("XMLcontent", "");
    list.close(option.name);
    list.close("optionslist");
    auto accepted = process_->command("setOptions", {list.bytes()});
    if (!accepted && !process_->alive()) return;  // what's wrong isn't the option
    if (process_->last_error().contains("Unknown option")) shared_->rejected_options.emplace(option.name);
  }
}

std::string DecompileSetup::fingerprint() const {
  std::string out = syntax_tree ? "tree" : "c";
  if (!c_code) out += " noc";
  if (jump_loads) out += " jumpload";
  out += ' ' + style;
  for (const DecompileOption& o : options) out += "\n" + o.element + " " + o.p1 + " " + o.p2 + " " + o.p3;
  return out;
}

void Decompiler::encode_options(Encoder& e, const std::vector<DecompileOption>& list) const {
  for (const DecompileOption& o : list) {
    if (shared_->rejected_options.contains(o.element)) continue;
    e.open(o.element);
    if (o.element == "protoeval" && o.p1 == kCompilerSpecEvaluation) {
      const std::string& model = model_.program().compiler_spec().eval_current;
      e.string("XMLcontent", model.empty() ? "default" : model);
    } else if (o.p2.empty() && o.p3.empty()) {
      e.string("XMLcontent", o.p1);
    } else {
      const auto param = [&](std::string_view element, const std::string& value) {
        e.open(element);
        e.string("XMLcontent", value);
        e.close(element);
      };
      param("param1", o.p1);
      param("param2", o.p2);  // even if empty, as param3 isn't
      if (!o.p3.empty()) param("param3", o.p3);
    }
    e.close(o.element);
  }
}

Result<void> Decompiler::apply(const DecompileSetup& setup) {
  // DecompileOptions.encode; left at Ghidra's defaults, with what it always sends.
  Encoder options(ids_);
  options.open("optionslist");
  encode_options(options, setup.options);
  options.close("optionslist");
  auto accepted = process_->command("setOptions", {options.bytes()});
  if (!accepted) return std::unexpected(accepted.error());
  if (*accepted != "t") return fail(Errc::Internal, "the decompiler didn't accept its options");
  // setOptions starts the process's actions over (Architecture::resetDefaults): "decompile" is
  // its root action again and jump table loads aren't recorded, whatever setAction said before.
  // The syntax tree's and C's switches are the process's own and stay.
  style_ = "decompile";
  sends_jump_loads_ = false;
  if (setup.style != style_) {
    auto changed = process_->command("setAction", {setup.style, ""});
    if (!changed) return std::unexpected(changed.error());
    if (*changed != "t") return fail(Errc::Internal, "the decompiler didn't change its style");
    style_ = setup.style;
  }
  if (setup.syntax_tree != sends_tree_) {
    auto changed = process_->command("setAction", {"", setup.syntax_tree ? "tree" : "notree"});
    if (!changed) return std::unexpected(changed.error());
    if (*changed != "t") return fail(Errc::Internal, "the decompiler didn't change its syntax tree");
    sends_tree_ = setup.syntax_tree;
  }
  if (setup.c_code != sends_code_) {
    auto changed = process_->command("setAction", {"", setup.c_code ? "c" : "noc"});
    if (!changed) return std::unexpected(changed.error());
    if (*changed != "t") return fail(Errc::Internal, "the decompiler didn't change its C");
    sends_code_ = setup.c_code;
  }
  if (setup.jump_loads != sends_jump_loads_) {
    auto changed = process_->command("setAction", {"", setup.jump_loads ? "jumpload" : "nojumpload"});
    if (!changed) return std::unexpected(changed.error());
    if (*changed != "t") return fail(Errc::Internal, "the decompiler didn't change its jump table loads");
    sends_jump_loads_ = setup.jump_loads;
  }
  applied_ = setup.fingerprint();
  return {};
}

Result<std::string> Decompiler::debug_dump(const program::Function& function, std::chrono::milliseconds timeout) {
  drop_stopped();
  if (process_ == nullptr || !process_->alive()) {
    if (auto r = configure(); !r) return std::unexpected(r.error());
  }
  DebugDump dump(*this, model_, ids_, *type_encoder_, *instructions_, function);
  process_->set_queries(&dump);
  type_encoder_->set_referenced(&dump.referenced());
  auto done = decompile(function, timeout);
  type_encoder_->set_referenced(nullptr);
  if (process_ != nullptr) process_->set_queries(this);
  if (!done) return std::unexpected(done.error());
  // The options as they went: DecompileOptions.encode.
  Encoder options(ids_);
  options.open("optionslist");
  encode_options(options, options_.options);
  options.close("optionslist");
  return dump.finish(shared_->specs->core_types, packed_xml(ids_, model_.program().addresses(), options.bytes(), true));
}

void Decompiler::stop() {
  const std::lock_guard<std::mutex> lock(process_mutex_);
  stopped_ = true;
  if (process_ != nullptr) process_->interrupt();
}

void Decompiler::drop_stopped() {
  // A stop kills the process even when it comes after the last command finished: nothing more
  // can be asked of what's left of it.
  if (!stopped_.exchange(false)) return;
  const std::lock_guard<std::mutex> lock(process_mutex_);
  process_.reset();
  registered_.reset();
}

Result<Decompiled> Decompiler::decompile(const program::Function& function, std::chrono::milliseconds timeout, const DecompileSetup* setup) {
  drop_stopped();
  if (process_ == nullptr || !process_->alive()) {
    if (auto r = configure(); !r) return std::unexpected(r.error());
  }
  const DecompileSetup standing{options_.options, options_.syntax_tree, {}, false};
  const DecompileSetup& wanted = setup != nullptr ? *setup : standing;
  if (wanted.fingerprint() != applied_) {
    if (auto r = apply(wanted); !r) return std::unexpected(r.error());
  }
  function_ = &function;
  default_signature_ = wanted.default_signature;
  pseudo_->reset();
  Encoder query(ids_);
  query.address(function.entry);
  Decompiled out;
  auto output = process_->command("decompileAt", {query.bytes()}, timeout);
  function_ = nullptr;
  // A root action other than "decompile" keeps something of each function it's run on: the
  // decompiler's second normalize of a function in one process isn't its first (a call's output
  // and the return value are found the second time). GraphASTScript gets the first, with a
  // process of its own each time; here the next decompile sends the options again, which builds
  // every root action anew (Architecture::resetDefaults).
  if (std::ranges::any_of(wanted.options, [](const DecompileOption& o) { return o.element == "setaction" && o.p1 != "decompile"; }) || wanted.style != "decompile") {
    applied_.clear();
  }
  if (!output) {
    if (process_->alive() && output.error().code != Errc::Internal) return std::unexpected(output.error());
    out.status = stopped_ ? Decompiled::Status::Stopped : output.error().message == "timeout" ? Decompiled::Status::Timeout : Decompiled::Status::Error;
    out.error = output.error().message;
    return out;
  }
  out.output = std::move(*output);
  out.error = process_->last_error();
  if (out.output.empty()) out.status = Decompiled::Status::Error;
  // Each function starts from nothing, as DecompInterface flushes after each one.
  if (auto flushed = process_->command("flushNative", {}); !flushed) return std::unexpected(flushed.error());
  return out;
}

Result<Decompiled> Decompiler::structure_graph(std::string_view graph, std::chrono::milliseconds timeout) {
  drop_stopped();
  if (process_ == nullptr || !process_->alive()) {
    if (auto r = configure(); !r) return std::unexpected(r.error());
  }
  Decompiled out;
  auto output = process_->command("structureGraph", {graph}, timeout);
  if (!output) {
    if (process_->alive() && output.error().code != Errc::Internal) return std::unexpected(output.error());
    out.status = stopped_ ? Decompiled::Status::Stopped : output.error().message == "timeout" ? Decompiled::Status::Timeout : Decompiled::Status::Error;
    out.error = output.error().message;
    return out;
  }
  out.output = std::move(*output);
  out.error = process_->last_error();
  if (out.output.empty()) out.status = Decompiled::Status::Error;
  return out;
}

std::optional<std::vector<std::uint8_t>> Decompiler::bytes(program::Address a, int size) {
  // DecompileCallback.getBytes: registers have none; what memory stops short of reads as zero.
  if (a.space == nullptr || a.space->type == program::SpaceType::Register) return std::nullopt;
  std::vector<std::uint8_t> out = model_.bytes(a, size);
  if (out.empty()) return std::nullopt;
  out.resize(static_cast<std::size_t>(size));
  return out;
}

Result<void> Decompiler::comments(program::Address a, int types, Encoder& result) {
  // getComments: what's in the body of the function at `a`; a function's plate is its header.
  const program::Function* f = function_ != nullptr && a == function_->entry ? function_ : model_.function_at(a);
  if (f == nullptr) return {};
  const auto comment = [&](std::string_view type, program::Address at, const std::string& text) {
    result.open("comment");
    result.string("type", type);
    result.address(a);
    result.address(at);
    result.open("text");
    result.string("XMLcontent", text);
    result.close("text");
    result.close("comment");
  };
  const std::vector<program::Comment>& all = shared_->comments;
  const auto of_kind = [&](std::string_view name, std::string_view type) {
    for (const auto& [first, last] : f->body) {
      for (auto it = std::ranges::lower_bound(all, first, {}, &program::Comment::address); it != all.end() && it->address <= last; ++it) {
        if (program::comment_kind_name(it->kind) == name && !(name == "PLATE" && it->address == a)) comment(type, it->address, it->text);
      }
    }
  };
  result.open("commentdb");
  if ((types & 8) != 0) {
    for (auto it = std::ranges::lower_bound(all, a, {}, &program::Comment::address); it != all.end() && it->address == a; ++it) {
      if (program::comment_kind_name(it->kind) == "PLATE") comment("header", a, it->text);
    }
  }
  if ((types & 1) != 0) of_kind("EOL", "user1");
  if ((types & 2) != 0) of_kind("PRE", "user2");
  if ((types & 4) != 0) of_kind("POST", "user3");
  if ((types & 8) != 0) of_kind("PLATE", "header");
  result.close("commentdb");
  return {};
}

const program::InstructionReader::Stored* Decompiler::instruction_at(program::Address a) const { return instructions_->find(a); }

bool Decompiler::under_instruction(program::Address a) const {
  const auto& all = instructions_->all();
  auto it = all.upper_bound(a);
  if (it == all.begin()) return false;
  --it;
  return it->first.space == a.space && a.offset - it->first.offset < static_cast<std::uint64_t>(instructions_->length(it->second));
}

int Decompiler::fall_offset(const program::InstructionReader::Stored& s) {
  // getPcodePacked: past the instructions in its delay slots too.
  int offset = instructions_->parsed_length(s);
  auto facts = instructions_->flow_facts(s);
  if (!facts || (*facts)->delay_slot_bytes <= 0) return offset;
  const int slots = (*facts)->delay_slot_bytes;
  for (int counted = 0; counted < slots;) {
    const auto* next = instruction_at(program::Address{s.address.space, s.address.offset + static_cast<std::uint64_t>(offset)});
    if (next == nullptr) break;
    const int length = instructions_->length(*next);
    offset += length;
    counted += length;
  }
  return offset;
}

Result<void> Decompiler::pcode(program::Address a, Encoder& result) {
  const auto* stored = instruction_at(a);
  if (stored == nullptr) {
    // getInstruction: what's there, read as an instruction for this function's sake.
    if (function_ == nullptr) return {};
    auto pseudo = pseudo_->at(a, function_->entry);
    if (!pseudo) return {};  // an empty answer: the decompiler sees bad data
    if (pseudo->ops.size() == 1 && pseudo->ops.front().opcode == "UNIMPLEMENTED") {
      result.open("unimpl");
      result.signed_integer("offset", pseudo->length);
      result.close("unimpl");
      return {};
    }
    encode_instruction(a, pseudo->ops, pseudo->fall_offset, 0, result);
    return {};
  }
  auto ops = instructions_->pcode(*stored, true);
  if (!ops) return {};  // as Ghidra's: logged, and an empty answer
  const int fall = fall_offset(*stored);
  if (ops->size() == 1 && ops->front().opcode == "UNIMPLEMENTED") {
    result.open("unimpl");
    result.signed_integer("offset", instructions_->length(*stored));
    result.close("unimpl");
    return {};
  }
  model_.override_pcode(*instructions_, *stored, *ops, fall);
  encode_instruction(a, *ops, fall, 0, result);
  return {};
}

int Decompiler::unstored_length(program::Address a) {
  if (function_ == nullptr) return 0;
  auto pseudo = pseudo_->at(a, function_->entry);
  return pseudo ? pseudo->length : 0;
}

void Decompiler::encode_instruction(program::Address a, const std::vector<lang::PcodeOpData>& ops, int fall, int param_shift, Encoder& result) {
  const program::AddressFactory& spaces = model_.program().addresses();
  const auto varnode = [&](const lang::PcodeVarnode& v) {
    result.open("addr");
    if (const program::AddressSpace* space = spaces.find(v.space)) result.space("space", *space);
    result.unsigned_integer("offset", v.offset);
    result.signed_integer("size", v.size);
    result.close("addr");
  };
  // PcodeEmitPacked.
  result.open("inst");
  result.signed_integer("offset", fall);
  if (param_shift != 0) result.signed_integer("paramshift", param_shift);
  result.address(a);
  for (const lang::PcodeOpData& op : ops) {
    result.open("op");
    result.signed_integer("code", op.code);
    result.signed_integer("size", static_cast<std::int64_t>(op.inputs.size()));
    if (op.output) {
      varnode(*op.output);
    } else {
      result.open("void");
      result.close("void");
    }
    for (const lang::PcodeVarnode& in : op.inputs) {
      if (in.space_ref) {
        result.open("spaceid");
        if (const program::AddressSpace* space = spaces.find(in.space)) result.space_index("name", space->unique);
        result.close("spaceid");
      } else {
        varnode(in);
      }
    }
    result.close("op");
  }
  result.close("inst");
}

Result<void> Decompiler::open_injects() {
  if (injects_ != nullptr) return {};
  auto library = InjectLibrary::load(model_.program(), instructions_->sleigh());
  if (!library) return std::unexpected(library.error());
  injects_ = std::make_unique<InjectLibrary>(std::move(*library));
  return {};
}

Result<void> Decompiler::open_computed() {
  if (computed_ != nullptr) return {};
  if (auto r = open_injects(); !r) return r;
  auto opened = ComputedPayloads::open(model_, instructions_->sleigh(), injects_->computed_unique_base());
  if (!opened) return std::unexpected(opened.error());
  computed_ = std::move(*opened);
  return {};
}

Result<void> Decompiler::pcode_inject(std::string_view name, Inject kind, Decoder& params, Encoder& result) {
  // getPcodeInject, reading its InjectContext as it goes.
  if (auto r = open_injects(); !r) return r;
  const InjectLibrary::Payload* payload = injects_->find(kind, std::string(name));
  if (payload == nullptr) return fail(Errc::NotFound, "No p-code injection with name: " + std::string(name));
  if (!payload->error.empty()) return fail(Errc::Parse, std::string(name) + ": " + payload->error);
  if (auto r = params.open("context"); !r) return r;
  auto base = params.read_address();
  if (!base) return std::unexpected(base.error());
  auto call = params.read_address();
  if (!call) return std::unexpected(call.error());
  lang::SnippetSite site;
  site.space = base->space->name;
  site.base = base->offset;
  site.call = call->offset;
  const auto varnodes = [&](std::vector<lang::PcodeVarnode>& out) -> Result<void> {
    (void)params.open();
    while (params.peek() != 0) {
      (void)params.open();
      auto at = params.read_address_attributes();
      if (!at) return std::unexpected(at.error());
      auto size = params.read_signed("size");
      if (!size) return std::unexpected(size.error());
      params.close();
      out.push_back({at->space->name, at->offset, static_cast<int>(*size), false});
    }
    params.close();
    return {};
  };
  if (params.peek() == ids_.element("input")) {
    if (auto r = varnodes(site.inputs); !r) return r;
  }
  if (params.peek() == ids_.element("output")) {
    if (auto r = varnodes(site.outputs); !r) return r;
  }
  params.close();
  // checkParameterRestrictions, for what comes from a spec.
  const auto check = [&](const std::vector<InjectLibrary::Parameter>& wanted, const std::vector<lang::PcodeVarnode>& given) {
    if (wanted.size() != given.size()) return false;
    for (std::size_t i = 0; i < wanted.size(); ++i) {
      if (wanted[i].size != 0 && wanted[i].size != given[i].size) return false;
    }
    return true;
  };
  if (payload->snippet >= 0 && (!check(payload->inputs, site.inputs) || !check(payload->outputs, site.outputs))) {
    return fail(Errc::NotFound, "Parameters do not match specification " + std::string(name));
  }
  int fall = 4;  // executable p-code has no instruction: a dummy length
  if (kind != Inject::Executable) {
    // getInstruction: what's there read as an instruction, for this function's sake, if need be.
    if (const auto* stored = instruction_at(*base)) {
      fall = fall_offset(*stored);
    } else {
      if (function_ == nullptr) return {};
      auto pseudo = pseudo_->at(*base, function_->entry);
      if (!pseudo) return {};  // logged by Ghidra, and an empty answer
      fall = pseudo->fall_offset;
    }
    site.next = site.base + static_cast<std::uint64_t>(fall);
  }
  // What a spec holds runs as compiled; the rest the language computes (Jvm).
  Result<std::vector<lang::PcodeOpData>> ops = fail(Errc::Unsupported, "dynamic p-code injection: " + std::string(name));
  if (payload->snippet >= 0) {
    ops = instructions_->sleigh().snippet_pcode(payload->snippet, site);
  } else if (ComputedPayloads::applies(model_.program())) {
    if (auto r = open_computed(); !r) return r;
    ops = kind == Inject::CallMechanism ? computed_->parameters(*base) : computed_->callother(name, site, *base);
  }
  if (!ops) return std::unexpected(ops.error());
  encode_instruction(*base, *ops, fall, payload->param_shift, result);
  return {};
}

Result<void> Decompiler::cpool_ref(const std::vector<std::uint64_t>& refs, Encoder& result) {
  if (!ComputedPayloads::applies(model_.program())) return fail(Errc::Unsupported, "this language has no constant pool");
  if (auto r = open_computed(); !r) return r;
  return computed_->constant(refs, *type_encoder_, result);
}
namespace {

constexpr int kMaxFunctionOffcut = 8;
constexpr std::uint64_t kHighSymbolIdBase = 0x4000000000000000ULL;  // HighSymbol.ID_BASE  // DecompileCallback.MAX_FUNCTION_OFFCUT
constexpr int kNormal = 0, kConstant = 1, kVolatile = 2;  // MutabilitySettingsDefinition
constexpr int kNoCategory = -1;

/// AddressXML.encode of a storage's varnodes: one <addr>, joined pieces if it takes several.
void encode_storage(Encoder& e, const program::VariableStorage& s, const program::AddressFactory& spaces, std::int64_t logical = 0) {
  if (s.varnodes.empty()) {
    e.open("addr");
    e.close("addr");
    return;
  }
  e.open("addr");
  if (s.varnodes.size() == 1 && logical == 0) {
    e.address_attributes(s.varnodes[0].address);
    e.signed_integer("size", s.varnodes[0].size);
  } else {
    e.space("space", *spaces.variable_space());
    for (std::size_t i = 0; i < s.varnodes.size(); ++i) {
      const program::Varnode& v = s.varnodes[i];
      char piece[96];
      std::snprintf(piece, sizeof piece, "%s:0x%llx:%d", v.address.space->name.c_str(), static_cast<unsigned long long>(v.address.offset & v.address.space->max_offset()), v.size);
      e.string_indexed("piece", static_cast<int>(i), piece);
    }
    if (logical != 0) e.unsigned_integer("logicalsize", static_cast<std::uint64_t>(logical));
  }
  e.close("addr");
}

/// SymbolEntry.encodeRangelist: where a symbol applies, from one address, or everywhere.
void encode_rangelist(Encoder& e, std::optional<program::Address> at) {
  e.open("rangelist");
  if (at && at->space->type != program::SpaceType::External) {
    e.open("range");
    e.space("space", *at->space);
    e.unsigned_integer("first", at->offset);
    e.unsigned_integer("last", at->offset);
    e.close("range");
  }
  e.close("rangelist");
}

void append_utf8(std::vector<std::uint8_t>& out, char32_t cp) {
  if (cp >= 0xd800 && cp <= 0xdfff) cp = '?';  // a lone surrogate, as getBytes(UTF_8)
  if (cp < 0x80) {
    out.push_back(static_cast<std::uint8_t>(cp));
  } else if (cp < 0x800) {
    out.push_back(static_cast<std::uint8_t>(0xc0 | (cp >> 6)));
    out.push_back(static_cast<std::uint8_t>(0x80 | (cp & 0x3f)));
  } else if (cp < 0x10000) {
    out.push_back(static_cast<std::uint8_t>(0xe0 | (cp >> 12)));
    out.push_back(static_cast<std::uint8_t>(0x80 | ((cp >> 6) & 0x3f)));
    out.push_back(static_cast<std::uint8_t>(0x80 | (cp & 0x3f)));
  } else {
    out.push_back(static_cast<std::uint8_t>(0xf0 | (cp >> 18)));
    out.push_back(static_cast<std::uint8_t>(0x80 | ((cp >> 12) & 0x3f)));
    out.push_back(static_cast<std::uint8_t>(0x80 | ((cp >> 6) & 0x3f)));
    out.push_back(static_cast<std::uint8_t>(0x80 | (cp & 0x3f)));
  }
}

bool storage_valid(const program::VariableStorage& s) {
  return s.kind != program::VariableStorage::Kind::Unassigned && s.kind != program::VariableStorage::Kind::Bad;
}

}  // namespace

int Decompiler::mutability(program::Address a) const {
  // MappedEntry.getMutabilityOfAddress.
  if (volatile_.contains(a) && !not_volatile_.contains(a)) return kVolatile;
  const program::MemoryBlock* block = model_.program().block_at(a);
  if (block == nullptr) return kNormal;
  if ((block->flags & program::MemoryBlock::Volatile) != 0) return kVolatile;
  if ((block->flags & program::MemoryBlock::Write) != 0) return kNormal;
  return model_.written_to(a) ? kNormal : kConstant;
}

void Decompiler::encode_hole(const program::AddressSpace& space, std::uint64_t first, std::uint64_t last, int kind, Encoder& result) {
  result.open("hole");
  if (kind == kConstant) result.boolean("readonly", true);
  if (kind == kVolatile) result.boolean("volatile", true);
  result.space("space", space);
  result.unsigned_integer("first", first);
  result.unsigned_integer("last", last);
  result.close("hole");
}

int Decompiler::extra_pop_override(const program::Function& f, program::Address addr) const {
  // getExtraPopOverride: a stack depth change marked on a call from the function decompiled.
  int extrapop = model_.functions().default_extrapop();
  if (function_ == nullptr || f.entry == function_->entry) return extrapop;
  for (const auto& [first, last] : function_->body) {
    const auto& changes = shared_->stack_depth_changes;
    for (auto it = changes.lower_bound(first); it != changes.end() && !(last < it->first); ++it) {
      for (const listing::ListingModel::Xref& ref : model_.references_from(it->first)) {
        if (is_flow_reference(ref.type) && ref.to == addr) extrapop = it->second;
      }
    }
  }
  return extrapop;
}

bool Decompiler::no_return_injection(const program::Function& f) {
  // FunctionPrototype.isNoReturnInjection.
  if (!f.call_fixup || !open_injects()) return false;
  const InjectLibrary::Payload* payload = injects_->find(Inject::CallFixup, *f.call_fixup);
  return payload != nullptr && !payload->falls_through;
}

bool Decompiler::is_union_type(const program::VarType& type) const {
  // UnionFacetSymbol.isUnionType: a union, or a pointer to one.
  if (type.kind != program::VarType::Kind::Stored) return false;
  const program::DataTypeManager& types = model_.types();
  const program::DataTypeRecord* t = types.find(type.id);
  const auto past_typedefs = [&] {
    while (t != nullptr && t->kind == program::TypeKind::Typedef) t = types.find(t->target);
  };
  past_typedefs();
  if (t != nullptr && t->kind == program::TypeKind::Pointer) {
    t = types.find(t->target);
    past_typedefs();
  }
  return t != nullptr && t->kind == program::TypeKind::Composite && t->is_union;
}

void Decompiler::encode_prototype(const program::Function& f, int extrapop_override, Encoder& e) {
  // FunctionPrototype.grabFromFunction, then encodePrototype.
  const program::FunctionManager& functions = model_.functions();
  const program::Function& g = functions.resolved(f);
  const std::string model = functions.convention_name(f);
  const program::PrototypeModel* proto = functions.convention(f);
  const program::Variable ret = functions.return_value(f);
  program::VarType return_type = functions.data_type(ret, true);
  program::VariableStorage return_storage = ret.storage;
  const compat::Profile& profile = model_.program().profile();
  const auto default_source = compat::Profile::lookup(profile.source_types, "DEFAULT");
  const bool signature_default = (default_source && g.signature_source() == *default_source) || (default_signature_ && &f == function_);
  bool output_lock = !signature_default && !(return_type.kind == program::VarType::Kind::Stored && return_type.id == 0);
  if (!storage_valid(return_storage)) {
    output_lock = false;
    return_storage = program::VariableStorage{};
    return_storage.kind = program::VariableStorage::Kind::Void;
    return_type = program::VarType::void_type();
  }
  const int purge = g.purge;
  // Function.UNKNOWN_STACK_DEPTH_CHANGE and INVALID_STACK_DEPTH_CHANGE.
  const bool no_purge = purge == std::numeric_limits<int>::max() || purge == std::numeric_limits<int>::max() - 1;
  const int extrapop = extrapop_override != model_.functions().default_extrapop() ? extrapop_override
                       : no_purge                                                  ? proto->extrapop()
                                                                                   : purge + proto->stackshift();
  e.open("prototype");
  if (extrapop == program::PrototypeModel::kUnknownExtrapop) {
    e.string("extrapop", "unknown");
  } else {
    e.signed_integer("extrapop", extrapop);
  }
  e.string("model", model);
  if (!model.empty() && model != "unknown") e.boolean("modellock", true);
  if (g.varargs()) e.boolean("dotdotdot", true);
  if (!signature_default && functions.parameters(f).empty()) e.boolean("voidlock", true);
  if (g.is_inline()) e.boolean("inline", true);
  if (g.noreturn() || no_return_injection(g)) e.boolean("noreturn", true);
  if (g.custom_storage()) e.boolean("custom", true);
  e.open("returnsym");
  if (output_lock) e.boolean("typelock", true);
  int size = type_encoder_->length(return_type);
  if (size < 0) size = 1;
  if (storage_valid(return_storage) && return_storage.kind != program::VariableStorage::Kind::Void) {
    encode_storage(e, return_storage, model_.program().addresses(), size != return_storage.size() ? size : 0);
  } else {
    e.open("addr");  // the decompiler uses the model's
    e.close("addr");
  }
  type_encoder_->reference(e, return_type, size);
  e.close("returnsym");
  if (g.call_fixup) {
    e.open("inject");
    e.string("XMLcontent", *g.call_fixup);
    e.close("inject");
  }
  e.close("prototype");
}

std::vector<Decompiler::HighLocal> Decompiler::local_symbols(const program::Function& f, bool default_names) {
  // LocalSymbolMap.grabFromFunction.
  const program::FunctionManager& functions = model_.functions();
  const program::Function& g = functions.resolved(f);
  std::vector<HighLocal> out;
  std::vector<std::string> merges;
  std::uint64_t next_id = 0;
  const auto key_of = [&](const program::Variable& v) { return v.symbol != 0 ? static_cast<std::uint64_t>(v.symbol) : kHighSymbolIdBase + next_id++; };
  const auto merged = [&](const std::string& name) {
    if (name.size() > 2 && name[name.size() - 2] == '$' && name.back() == '1') merges.push_back(name);
  };
  const auto valid = [&](const program::Variable& v, const program::VarType& type) {
    if (!storage_valid(v.storage)) return false;
    const int length = type_encoder_->length(type);
    return length > 0 && v.storage.size() >= length;
  };
  const auto entry_plus = [&](int offset) {
    return program::Address{f.entry.space, (f.entry.offset + static_cast<std::uint64_t>(static_cast<std::int64_t>(offset))) & f.entry.space->max_offset()};
  };
  // Functions hand these out by value: keep them where the symbols can point at them.
  locals_ = functions.local_variables(f);
  for (const program::Variable& v : locals_) {
    const program::VarType type = functions.data_type(v);
    if (!valid(v, type)) continue;
    merged(v.name);
    std::optional<program::Address> at;
    if (v.storage.is_hash()) {
      at = entry_plus(v.first_use);
    } else {
      const program::SpaceType first = v.storage.varnodes.front().address.space->type;
      if (first != program::SpaceType::Stack && first != program::SpaceType::Ram) at = entry_plus(v.first_use);
    }
    out.push_back({key_of(v), type, {{&v, at}}, !type_encoder_->is_undefined(type), true, -1, std::nullopt});
  }
  const compat::Profile& profile = model_.program().profile();
  const bool lock = compat::Profile::lookup(profile.source_types, "DEFAULT") != std::optional<int>(g.signature_source()) && !(default_signature_ && &f == function_);
  const program::Address before_entry{f.entry.space, (f.entry.offset - 1) & f.entry.space->max_offset()};
  params_ = functions.parameters(f);
  bool invalid = false;
  const std::size_t first_param = out.size();
  int slot = 0;
  for (const program::Variable& v : params_) {
    const program::VarType type = functions.data_type(v);
    if (!valid(v, type)) {
      invalid = true;  // only a partial prototype: the decompiler recovers the rest
      break;
    }
    merged(v.name);
    const bool name_lock = default_names || (!v.name.starts_with("local_") && !v.name.starts_with("param_"));
    out.push_back({key_of(v), type, {{&v, v.storage.is_stack() ? std::nullopt : std::optional(before_entry)}}, lock, name_lock, slot++, std::nullopt});
  }
  if (invalid) {
    for (std::size_t i = first_param; i < out.size(); ++i) out[i].type_lock = false;
  }
  std::vector<HighLocal> equates;
  equates_of(f, next_id, equates);
  const std::size_t peak = out.size() + equates.size();
  // grabMerges: "x$1", "x$2" … are more places for "x", if all are locked to the same type.
  for (const std::string& name : merges) {
    const std::string base_name = name.substr(0, name.size() - 2);
    const auto named = [&](const std::string& wanted) {
      return std::ranges::find_if(out, [&](const HighLocal& l) { return l.entries.front().variable->name == wanted; });
    };
    auto base = named(base_name);
    if (base == out.end() || !base->type_lock) continue;
    for (int index = 1;; ++index) {
      auto next = named(base_name + '$' + std::to_string(index));
      if (next == out.end() || !next->type_lock || next->slot >= 0 || !next->type.same(base->type) || !next->entries.front().first_use) break;
      const HighLocal::Entry moved = next->entries.front();
      out.erase(next);
      base = named(base_name);
      base->entries.push_back(moved);
    }
  }
  std::ranges::move(equates, std::back_inserter(out));
  // symbolMap is a HashMap on the symbol's id: by bucket, then as they went in.
  std::size_t capacity = 16;
  while (peak > capacity / 4 * 3) capacity *= 2;
  const auto bucket = [&](const HighLocal& l) {
    const auto h = static_cast<std::uint32_t>(l.key ^ (l.key >> 32));
    return (h ^ (h >> 16)) & (capacity - 1);
  };
  std::ranges::stable_sort(out, {}, bucket);
  return out;
}

void Decompiler::equates_of(const program::Function& f, std::uint64_t& next_id, std::vector<HighLocal>& out) {
  // LocalSymbolMap.grabEquates.
  const auto add = [&](const std::string& name, std::int64_t value, std::uint64_t hash, program::Address at) {
    HighLocal local;
    local.key = kHighSymbolIdBase + next_id++;
    local.equate = HighLocal::Equate{name, static_cast<std::uint64_t>(value), hash, at};
    out.push_back(std::move(local));
  };
  for (const auto& [first, last] : f.body) {
    const auto& at = shared_->equates_at;
    for (auto it = at.lower_bound(first); it != at.end() && !(last < it->first); ++it) {
      const program::Address where = it->first;
      for (const std::size_t index : it->second) {
        const program::Equate& equate = shared_->equates[index];
        const std::string name = program::equate_display_name(equate, model_.types());
        for (const program::EquateRef& ref : equate.refs) {
          if (ref.address != where) continue;
          if (ref.hash != 0) {
            add(name, equate.value, ref.hash, where);
            continue;
          }
          // Every copy of the constant in the instruction.
          const auto* stored = instruction_at(where);
          if (stored == nullptr) continue;
          auto ops = instructions_->pcode(*stored, true);
          if (!ops) continue;
          for (const std::uint64_t hash : constant_hashes(*ops, where, equate.value)) add(name, equate.value, hash, where);
        }
      }
    }
  }
}

void Decompiler::encode_equate(const HighLocal& local, Encoder& e) {
  // EquateSymbol.encode, then its DynamicEntry.
  const HighLocal::Equate& equate = *local.equate;
  const std::string_view format = equate_format(equate.name);
  e.open("mapsym");
  e.open("equatesymbol");
  e.string("name", format.empty() ? equate.name : std::string());
  e.boolean("typelock", false);
  e.boolean("namelock", format.empty());
  e.signed_integer("cat", 1);
  if (!format.empty()) e.string("format", format);
  e.open("value");
  e.unsigned_integer("XMLcontent", equate.value);
  e.close("value");
  e.close("equatesymbol");
  e.open("hash");
  e.unsigned_integer("val", equate.hash);
  e.close("hash");
  encode_rangelist(e, equate.at);
  e.close("mapsym");
}

void Decompiler::encode_high_function(const program::Function& f, program::Address entry, int size, bool default_names, int extrapop, Encoder& e) {
  const program::FunctionManager& functions = model_.functions();
  const program::SymbolTable& symbols = model_.symbols();
  const program::Function& g = functions.resolved(f);
  const compat::Profile& profile = model_.program().profile();
  const std::string name = f.symbol != nullptr ? symbols.name(*f.symbol) : "UndefinedFunction_" + program::ghidra_address_string(f.entry);
  // HighFunctionSymbol.getNamespace: a thunk's own, unless that's the global one.
  std::int64_t space = f.symbol != nullptr ? symbols.parent_namespace(*f.symbol) : 0;
  for (const program::Function* t = &f; space == 0 && t->thunked;) {
    const program::Function* next = functions.find(*t->thunked);
    if (next == nullptr || next->symbol == nullptr) break;
    t = next;
    space = symbols.parent_namespace(*t->symbol);
  }
  const program::Symbol* parent = space != 0 ? symbols.find(space) : nullptr;
  const auto library = compat::Profile::lookup(profile.symbol_types, "LIBRARY");
  const bool to_global = parent == nullptr || (library && parent->type == *library);  // collapseToGlobal
  const std::int64_t space_id = to_global ? 0 : space;

  e.open("doc");
  e.unsigned_integer("id", static_cast<std::uint64_t>(space_id));
  e.open("mapsym");
  e.open("function");
  e.unsigned_integer("id", f.symbol != nullptr ? static_cast<std::uint64_t>(f.symbol->id) : ~std::uint64_t{0});  // an UndefinedFunction's is -1
  e.string("name", name);
  e.signed_integer("size", size);
  if (g.is_inline()) e.boolean("inline", true);
  if (g.noreturn()) e.boolean("noreturn", true);
  e.address(entry);
  // LocalSymbolMap.encodeLocalDb.
  e.open("localdb");
  e.boolean("lock", false);
  e.space("main", *model_.program().addresses().stack_space());
  e.open("scope");
  e.string("name", name);
  e.open("parent");
  e.unsigned_integer("id", static_cast<std::uint64_t>(space_id));
  e.close("parent");
  e.open("rangelist");
  e.close("rangelist");
  e.open("symbollist");
  std::vector<HighLocal> locals = local_symbols(f, default_names);
  for (const HighLocal& l : locals) {
    if (l.equate) {
      encode_equate(l, e);
      continue;
    }
    const program::Variable& v = *l.entries.front().variable;
    const bool hash = v.storage.is_hash();
    // newDynamicSymbol: a union's field, chosen for one op.
    const bool facet = hash && hash_method(v.storage.varnodes.front().address.offset) > 3 && is_union_type(l.type);
    const std::string_view element = facet ? "facetsymbol" : "symbol";
    e.open("mapsym");
    e.open(element);
    if (v.symbol != 0) e.unsigned_integer("id", static_cast<std::uint64_t>(v.symbol));
    e.string("name", v.name);
    e.boolean("typelock", l.type_lock);
    e.boolean("namelock", l.name_lock);
    const int kind = hash || !storage_valid(v.storage) || v.storage.varnodes.empty() ? kNormal : mutability(v.storage.varnodes.front().address);
    if (kind == kConstant) e.boolean("readonly", true);
    if (kind == kVolatile) e.boolean("volatile", true);
    if (l.type_lock) e.boolean("merge", false);  // HighSymbol.isIsolated
    if (v.storage.auto_param == program::VariableStorage::Auto::This) e.boolean("thisptr", true);
    if (v.storage.auto_param == program::VariableStorage::Auto::ReturnStoragePtr) e.boolean("hiddenretparm", true);
    e.signed_integer("cat", facet ? 2 : l.slot >= 0 ? 0 : kNoCategory);
    if (l.slot >= 0) e.unsigned_integer("index", static_cast<std::uint64_t>(l.slot));
    if (facet) {
      e.signed_integer("field", facet_field(v.name));
      e.boolean("addrtied", facet_at_address(v.name));
    }
    type_encoder_->reference(e, l.type, hash ? type_encoder_->length(l.type) : v.storage.size());
    e.close(element);
    for (const HighLocal::Entry& place : l.entries) {
      const program::VariableStorage& storage = place.variable->storage;
      if (storage.is_hash()) {  // DynamicEntry.encode
        e.open("hash");
        e.unsigned_integer("val", storage.varnodes.front().address.offset);
        e.close("hash");
      } else {  // MappedEntry.encode: a float's logical size where its storage differs
        const int length = type_encoder_->length(l.type);
        encode_storage(e, storage, model_.program().addresses(), length != storage.size() && type_encoder_->is_float(l.type) ? length : 0);
      }
      encode_rangelist(e, place.first_use);
    }
    e.close("mapsym");
  }
  e.close("symbollist");
  e.close("scope");
  e.close("localdb");
  encode_prototype(f, extrapop, e);
  if (f.symbol != nullptr) {
    if (auto overrides = shared_->overrides.find(f.symbol->id); overrides != shared_->overrides.end()) encode_overrides(overrides->second, e);
  }
  e.close("function");
  // The function symbol's MappedEntry: where it is, everywhere.
  e.open("addr");
  e.address_attributes(entry);
  e.signed_integer("size", size);
  e.close("addr");
  encode_rangelist(e, std::nullopt);
  e.close("mapsym");
  e.close("doc");
}

void Decompiler::encode_overrides(const DecompilerShared::Overrides& overrides, Encoder& e) {
  const auto destination = [&](program::Address a) {
    e.open("dest");
    e.address_attributes(a);
    e.close("dest");
  };
  if (!overrides.jump_tables.empty()) {
    e.open("jumptablelist");
    for (const DecompilerShared::JumpTable& table : overrides.jump_tables) {
      e.open("jumptable");
      if (table.format != 0) e.unsigned_integer("format", static_cast<std::uint64_t>(table.format));
      e.address(table.branch);
      if (!table.destinations.empty()) {
        e.open("basicoverride");
        for (const program::Address a : table.destinations) destination(a);
        e.close("basicoverride");
      }
      e.close("jumptable");
    }
    e.close("jumptablelist");
  }
  if (!overrides.prototypes.empty()) {
    e.open("override");
    for (const auto& [at, signature] : overrides.prototypes) {
      // HighFunctionDBUtil.getFirstVarArg.
      int first_vararg = -1;
      if (auto target = model_.primary_call(at)) {
        const program::Function* callee = model_.function_at(*target);
        if (callee != nullptr && model_.functions().resolved(*callee).varargs()) first_vararg = static_cast<int>(model_.functions().parameters(*callee).size());
      }
      e.open("protooverride");
      e.address(at);
      (void)type_encoder_->prototype(e, signature, true, first_vararg);
      e.close("protooverride");
    }
    e.close("override");
  }
}

void Decompiler::encode_function(const program::Function& f, program::Address addr, bool default_names, Encoder& result) {
  // DecompileCallback.encodeFunction.
  program::Address end_hole = addr;
  const std::pair<program::Address, program::Address>* range = nullptr;
  for (const auto& r : f.body) {
    if (r.first.space == addr.space && addr >= r.first && addr <= r.second) range = &r;
  }
  if (range != nullptr && f.entry >= range->first && f.entry <= range->second) {
    const auto diff = static_cast<std::int64_t>(addr.offset - f.entry.offset);
    if (diff < 0) {
      end_hole = program::Address{f.entry.space, f.entry.offset - 1};
    } else if (diff < kMaxFunctionOffcut) {
      auto size = static_cast<std::int64_t>(range->second.offset - f.entry.offset) + 1;
      if (size <= 0) {
        size = 1;
      } else if (size > kMaxFunctionOffcut) {
        size = kMaxFunctionOffcut;
      }
      encode_high_function(f, f.entry, static_cast<int>(size), default_names, extra_pop_override(f, addr), result);
      return;
    } else {
      end_hole = range->second;
    }
  } else if (range != nullptr) {
    end_hole = range->second;
  }
  encode_hole(*addr.space, addr.offset, end_hole.offset, kConstant, result);
}

std::optional<program::Address> Decompiler::external_reference(program::Address a) const {
  // getExternalReference: a defined pointer here whose primary reference leaves the program.
  const program::DefinedData* d = model_.defined_data_containing(a);
  if (d == nullptr || d->address != a || !program::is_pointer(model_.types(), d->type)) return std::nullopt;
  auto it = model_.references().from().find(a);
  if (it == model_.references().from().end()) return std::nullopt;
  for (const program::Reference& r : it->second) {
    if (r.op == 0 && r.primary && r.to.space->type == program::SpaceType::External) return r.to;
  }
  return std::nullopt;
}

std::uint64_t Decompiler::namespace_for_result(std::int64_t space) const {
  // encodeResult: a library counts as the global namespace.
  const program::Symbol* parent = space != 0 ? model_.symbols().find(space) : nullptr;
  const auto library = compat::Profile::lookup(model_.program().profile().symbol_types, "LIBRARY");
  return parent == nullptr || (library && parent->type == *library) ? 0 : static_cast<std::uint64_t>(space);
}

bool Decompiler::encode_data(const program::DefinedData* data, program::Address at, Encoder& result) {
  // encodeData: `data` is none for an undefined byte, which is DataType.DEFAULT.
  const program::Address where = data != nullptr ? data->address : at;
  const int length = data != nullptr ? data->length : 1;
  const std::int64_t type = data != nullptr ? data->type : 0;
  const program::Symbol* symbol = model_.primary_symbol(where);
  const bool dynamic = symbol == nullptr && model_.has_dynamic_symbol(where);
  // MappedDataEntry.getMutability: the data's own setting first.
  int kind = mutability(where);
  if (data != nullptr) {
    if (const program::DataSettings::Value* v = model_.data_settings().find(model_.types(), data->address, data->type, "mutability"); v != nullptr && v->number) {
      kind = *v->number == 1 ? kVolatile : *v->number == 2 ? kConstant : *v->number == 3 ? kNormal : kind;
    }
  }
  if (symbol == nullptr && !dynamic && type == 0 && kind == kNormal) return false;
  std::uint64_t id = 0;
  std::string name;
  std::uint64_t space = 0;
  if (symbol != nullptr) {
    id = static_cast<std::uint64_t>(symbol->id);
    name = model_.symbols().name(*symbol);
    space = namespace_for_result(model_.symbols().parent_namespace(*symbol));
  } else {
    name = model_.dynamic_name(where);
  }
  result.open("doc");
  result.unsigned_integer("id", space);
  result.open("mapsym");
  result.open("symbol");
  if (id != 0) result.unsigned_integer("id", id);  // a dynamic symbol has none to give
  result.string("name", name);
  result.boolean("typelock", true);
  result.boolean("namelock", true);
  if (kind == kConstant) result.boolean("readonly", true);
  if (kind == kVolatile) result.boolean("volatile", true);
  result.boolean("merge", false);
  result.signed_integer("cat", kNoCategory);
  type_encoder_->reference(result, type, length);
  result.close("symbol");
  result.open("addr");
  result.address_attributes(where);
  result.signed_integer("size", length);
  result.close("addr");
  encode_rangelist(result, std::nullopt);
  result.close("mapsym");
  result.close("doc");
  return true;
}

void Decompiler::encode_label(const program::Symbol* symbol, program::Address at, Encoder& result) {
  // A dynamic symbol has only a name, in the global namespace.
  result.open("doc");
  result.unsigned_integer("id", symbol != nullptr ? namespace_for_result(model_.symbols().parent_namespace(*symbol)) : 0);
  result.open("mapsym");
  result.open("labelsym");
  result.unsigned_integer("id", 0);
  result.string("name", symbol != nullptr ? model_.symbols().name(*symbol) : model_.dynamic_name(at));
  result.boolean("typelock", true);
  result.boolean("namelock", true);
  const int kind = mutability(at);
  if (kind == kConstant) result.boolean("readonly", true);
  if (kind == kVolatile) result.boolean("volatile", true);
  result.boolean("merge", false);
  result.signed_integer("cat", kNoCategory);
  result.close("labelsym");
  result.open("addr");
  result.address_attributes(at);
  result.signed_integer("size", 1);
  result.close("addr");
  encode_rangelist(result, std::nullopt);
  result.close("mapsym");
  result.close("doc");
}

void Decompiler::encode_external(const program::Symbol* symbol, program::Address at, Encoder& result) {
  // encodeExternalRef: the address of the reference stands for the function, which has none.
  result.open("doc");
  result.unsigned_integer("id", 0);
  result.open("mapsym");
  result.open("externrefsymbol");
  if (symbol != nullptr) result.string("name", model_.symbols().name(*symbol) + "_exref");
  result.address(at);
  result.close("externrefsymbol");
  result.open("addr");
  result.address_attributes(at);
  result.signed_integer("size", 1);
  result.close("addr");
  encode_rangelist(result, std::nullopt);
  result.close("mapsym");
  result.close("doc");
}

Result<void> Decompiler::mapped_symbols(program::Address a, Encoder& result) {
  // getMappedSymbols through lookupSymbol.
  if (a.space == nullptr) return {};
  if (auto to = external_reference(a)) {
    encode_external(model_.primary_symbol(*to), a, result);
    return {};
  }
  const bool ours = function_ != nullptr && std::ranges::any_of(function_->body, [&](const auto& r) { return r.first.space == a.space && a >= r.first && a <= r.second; });
  const program::Function* f = ours ? function_ : model_.function_containing(a);
  if (f != nullptr) {
    encode_function(*f, a, function_ != nullptr && a == function_->entry, result);
    return {};
  }
  if (model_.program().registers().at(a.space, a.offset, 0) == nullptr) {
    // getDataContaining: undefined bytes count as data, what's under an instruction doesn't.
    const program::DefinedData* data = model_.defined_data_containing(a);
    if (data != nullptr || (model_.program().block_at(a) != nullptr && !under_instruction(a))) {
      if (!encode_data(data, a, result)) encode_hole(*a.space, a.offset, a.offset, mutability(a), result);
      return {};
    }
    // Labels with no real data type, as at addresses without a memory block.
    const program::Symbol* symbol = model_.primary_symbol(a);
    if ((symbol != nullptr && model_.symbols().parent_namespace(*symbol) == 0) || (symbol == nullptr && model_.has_dynamic_symbol(a))) {
      encode_label(symbol, a, result);
      return {};
    }
  }
  encode_hole(*a.space, a.offset, a.offset, mutability(a), result);
  return {};
}

Result<void> Decompiler::external_ref(program::Address a, Encoder& result) {
  // getExternalRef.
  const program::Function* f = function_ != nullptr && function_->entry == a ? function_ : nullptr;
  if (f == nullptr) {
    if (auto to = external_reference(a)) {
      f = model_.function_at(*to);
      if (f == nullptr) {
        // HighFunctionShellSymbol: its name and that it's a function, at the reference.
        const program::Symbol* symbol = model_.primary_symbol(*to);
        result.open("doc");
        result.unsigned_integer("id", 0);
        result.open("mapsym");
        result.open("function");
        result.unsigned_integer("id", symbol != nullptr ? static_cast<std::uint64_t>(symbol->id) : (std::uint64_t{1} << 61) | a.offset);
        result.string("name", symbol != nullptr ? model_.symbols().name(*symbol) : model_.dynamic_name(*to));
        result.signed_integer("size", 1);
        result.address(a);
        result.close("function");
        result.open("addr");
        result.address_attributes(a);
        result.signed_integer("size", 1);
        result.close("addr");
        encode_rangelist(result, std::nullopt);
        result.close("mapsym");
        result.close("doc");
        return {};
      }
    } else {
      f = model_.function_at(a);
    }
  }
  if (f != nullptr) encode_high_function(*f, a, 2, false, extra_pop_override(*f, a), result);
  return {};
}

Result<void> Decompiler::namespace_path(std::uint64_t id, Encoder& result) {
  // HighFunction.encodeNamespace: from the root; a library counts as it.
  const program::SymbolTable& symbols = model_.symbols();
  const auto library = compat::Profile::lookup(model_.program().profile().symbol_types, "LIBRARY");
  std::vector<const program::Symbol*> path;
  for (const program::Symbol* s = symbols.find(static_cast<std::int64_t>(id)); s != nullptr; s = symbols.find(symbols.parent_namespace(*s))) {
    if (library && s->type == *library) break;
    path.insert(path.begin(), s);
  }
  result.open("parent");
  result.open("val");
  result.close("val");
  for (const program::Symbol* s : path) {
    result.open("val");
    result.unsigned_integer("id", static_cast<std::uint64_t>(s->id));
    result.string("XMLcontent", symbols.name(*s));
    result.close("val");
  }
  result.close("parent");
  return {};
}

Result<bool> Decompiler::name_used(std::string_view name, std::uint64_t first, std::uint64_t last) {
  // isNameUsed: anything of that name in the namespaces from `first` up to `last`, or just too
  // many of that name to say.
  constexpr int kMaxSymbolCount = 16;  // DecompileCallback.MAX_SYMBOL_COUNT
  const program::SymbolTable& symbols = model_.symbols();
  const auto library = compat::Profile::lookup(model_.program().profile().symbol_types, "LIBRARY");
  std::vector<std::int64_t> path;
  for (auto id = static_cast<std::int64_t>(first); id != static_cast<std::int64_t>(last) && id != 0;) {
    const program::Symbol* s = symbols.find(id);
    if (s == nullptr || (library && s->type == *library)) break;
    path.push_back(id);
    id = symbols.parent_namespace(*s);
  }
  auto it = shared_->names.find(name);
  if (it == shared_->names.end()) return false;
  int count = 0;
  for (const program::Symbol* s : it->second) {
    if (++count > kMaxSymbolCount) return true;
    const std::int64_t space = symbols.parent_namespace(*s);
    if (space != 0 && std::ranges::find(path, space) != path.end()) return true;
  }
  return false;
}

Result<void> Decompiler::register_by_name(std::string_view name, Encoder& result) {
  const program::Register* reg = model_.program().registers().find(name);
  if (reg == nullptr) return fail(Errc::NotFound, "No Register Defined: " + std::string(name));
  result.open("addr");
  result.space("space", *reg->space);
  result.unsigned_integer("offset", reg->offset);
  result.signed_integer("size", reg->min_bytes());
  result.close("addr");
  return {};
}

std::string Decompiler::register_name(program::Address a, int size) {
  const program::Register* reg = model_.program().registers().at(a.space, a.offset, size);
  return reg != nullptr ? reg->name : std::string();
}

Result<void> Decompiler::tracked_registers(program::Address a, Encoder& result) {
  // encodeTrackedPointSet: every register with a whole value here.
  result.open("tracked_pointset");
  result.address_attributes(a);
  // Only a register with a stored or default value somewhere can have one here.
  for (const program::Register* r : model_.register_context().with_values_in_order()) {
    const program::Register& reg = *r;
    if (reg.context) continue;
    const auto value = model_.register_context().value(reg, a);
    if (!value || !value->has_value()) continue;
    result.open("set");
    result.space("space", *reg.space);
    result.unsigned_integer("offset", reg.offset);
    result.signed_integer("size", reg.min_bytes());
    result.unsigned_integer("val", std::strtoull(value->unsigned_hex().c_str(), nullptr, 16));
    result.close("set");
  }
  result.close("tracked_pointset");
  return {};
}

std::string Decompiler::user_op_name(int index) {
  const auto& names = instructions_->user_op_names();
  return static_cast<std::size_t>(index) < names.size() ? names[static_cast<std::size_t>(index)] : std::string();
}

Result<void> Decompiler::data_type(std::string_view name, std::int64_t id, Encoder& result) {
  (void)type_encoder_->by_id(result, name, id);
  return {};
}

std::string Decompiler::symbol_name(const program::Symbol& symbol) const {
  // getSymbolName: namespaces become a prefix, but for the function being decompiled.
  const program::SymbolTable& symbols = model_.symbols();
  std::string prefix;
  for (const program::Symbol* s = symbols.find(symbols.parent_namespace(symbol)); s != nullptr; s = symbols.find(symbols.parent_namespace(*s))) {
    if (function_ != nullptr && function_->symbol == s) continue;
    prefix = symbols.name(*s) + "_" + prefix;
  }
  return prefix + symbols.name(symbol);
}

std::string Decompiler::code_label(program::Address a) {
  const program::Symbol* symbol = model_.primary_symbol(a);
  if (symbol != nullptr) return symbol_name(*symbol);
  return model_.has_dynamic_symbol(a) ? model_.dynamic_name(a) : std::string();
}

std::optional<StringData> Decompiler::string_data(program::Address a, int max_chars, std::string_view, std::uint64_t type_id) {
  // getStringData: the string defined there, else what's in memory read as one.
  const program::Program& program = model_.program();
  std::optional<std::u32string> value;
  const program::DefinedData* data = model_.defined_data_containing(a);
  program::StringData defined;
  if (data != nullptr) defined = program::string_data(program, model_.types(), model_.data_settings(), *data, static_cast<int>(a.offset - data->address.offset));
  if (defined.is_string) {
    value = std::move(defined.value);
  } else {
    value = program::terminated_string(program, a, type_encoder_->char_size(type_id), max_chars);
  }
  if (!value || value->find(U'\uFFFD') != std::u32string::npos) return std::nullopt;
  // StringData: cut to the length Java's String has, in UTF-16 units.
  StringData out;
  std::size_t units = 0;
  for (const char32_t cp : *value) {
    units += cp > 0xffff ? 2 : 1;
    if (units > static_cast<std::size_t>(max_chars)) {
      out.truncated = true;
      break;
    }
    append_utf8(out.bytes, cp);
  }
  return out;
}

}  // namespace geryon::decomp
