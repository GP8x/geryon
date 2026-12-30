// ProgramDB.setLanguage within a language: another of its compiler specs, and the
// processor's own markup put right after it (LanguageFixupUtil.applyPSpecFixups).

#include <algorithm>
#include <cctype>
#include <tuple>
#include <charconv>
#include <set>
#include <variant>

#include "geryon/edit/editor.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/symbols.hh"
#include "range_map.hh"
#include "records.hh"

namespace geryon::edit {

namespace {

using namespace detail;
using program::Address;
using program::AddressSet;
using program::MemoryBlock;
using program::SubBlock;
using db::Record;
using db::Value;

/// XmlUtilities.parseInt: decimal, or hex after 0x.
std::optional<std::int64_t> spec_int(std::string_view text) {
  int base = 10;
  if (text.starts_with("0x") || text.starts_with("0X")) {
    text.remove_prefix(2);
    base = 16;
  }
  std::int64_t v = 0;
  const auto [end, err] = std::from_chars(text.data(), text.data() + text.size(), v, base);
  if (text.empty() || err != std::errc{} || end != text.data() + text.size()) return std::nullopt;
  return v;
}

/// XmlUtilities.parseBoolean.
bool spec_boolean(const std::optional<std::string>& text) { return text && (*text == "true" || *text == "yes" || *text == "y"); }

/// MemoryBlockDefinition's mode: "rw" unless given; r, w, x and v.
std::uint8_t spec_flags(const std::optional<std::string>& mode) {
  std::string m = mode.value_or("rw");
  for (char& c : m) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return static_cast<std::uint8_t>((m.find('r') != std::string::npos ? MemoryBlock::Read : 0) | (m.find('w') != std::string::npos ? MemoryBlock::Write : 0) |
                                   (m.find('x') != std::string::npos ? MemoryBlock::Execute : 0) | (m.find('v') != std::string::npos ? MemoryBlock::Volatile : 0));
}

/// A MemoryBlockException: logged, and the block left out of the processor's set.
struct Refused {
  std::string why;
};

}  // namespace

Result<void> Editor::set_compiler_spec(const std::string& compiler_spec_id, const listing::ListingModel& model, std::vector<std::string>* notes) {
  if (program_ == nullptr) return fail(Errc::Unsupported, "an archive's compiler spec is its architecture's (set_archive_architecture)");
  program::Program& p = *program_;
  if (compiler_spec_id == p.compiler_spec_id()) return {};
  const lang::LanguageDescription& language = p.language();
  if (std::ranges::none_of(language.compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == compiler_spec_id; })) {
    return fail(Errc::NotFound, "language " + p.language_id() + " has no compiler spec " + compiler_spec_id);
  }
  // Same language, same version: a compiler spec change only. Another version is disassembled
  // again throughout, as Ghidra's upgrade does it.
  if (p.language_version() != language.version) {
    return fail(Errc::Unsupported, "the program's language is version " + p.language_version() + ", the installed one " + language.version +
                                       ": Ghidra upgrades it first");
  }
  const compat::Profile& profile = *profile_;
  const auto organization = compat::Profile::lookup(profile.compiler_organizations, p.language_id() + "/" + compiler_spec_id);
  if (!organization || *organization < 0 || static_cast<std::size_t>(*organization) >= profile.organizations.size()) {
    return fail(Errc::Unsupported, "Ghidra " + std::string(profile.ghidra_version) + " has no data organization for " + p.language_id() + " with " + compiler_spec_id);
  }
  // ProgramCompilerSpec.resetProgramOptions: restoreDefaultValue removes a stored option.
  std::vector<std::string> extensions;
  for (const program::StoredOption& o : p.options()) {
    if (o.list == "Specification Extensions") extensions.push_back(o.name);
  }
  for (const std::string_view name : {"Prototype Evaluation", "Output Language"}) {
    if (auto r = remove_option("Decompiler", name); !r) return r;
  }
  for (const std::string& name : extensions) {
    if (auto r = remove_option("Specification Extensions", name); !r) return r;
  }
  const std::string before = p.compiler_spec_id();
  if (auto r = p.set_compiler_spec(compiler_spec_id); !r) return r;
  auto done = [&]() -> Result<void> {
    // ProgramDataTypeManager.languageChanged: setProgramArchitecture(store).
    if (auto r = store_organization(static_cast<std::size_t>(*organization), std::pair{p.language_id(), compiler_spec_id}); !r) return r;
    if (auto r = touch_own_archive(); !r) return r;
    if (auto r = apply_pspec_fixups(model, notes); !r) return r;
    // The Program rows ProgramDB.setLanguage writes (the language's two as they were).
    for (const auto& [key, value] : {std::pair<std::string_view, std::string>{"Language ID", p.language_id()},
                                     {"Compiler Spec ID", compiler_spec_id},
                                     {"Language Version", p.language_version()}}) {
      db::Record r;
      r.key = string_value(key);
      r.values.push_back(string_value(value));
      if (auto w = writer_->put("Program", r); !w) return w;
    }
    return {};
  }();
  if (!done) {
    // The step is undone: the program goes back to the spec it has stored.
    (void)p.set_compiler_spec(before);
    forget_types();
    conventions_.reset();
    return done;
  }
  conventions_.reset();
  return {};
}

namespace {

constexpr std::string_view kRegisterMaps = "Range Map - Register_";

/// A language's boolean property from its .pspec ("true", any case, as Boolean.valueOf reads it).
bool property_true(const lang::LanguageDescription& language, std::string_view key) {
  auto pspec = lang::read_processor_spec(language.processor_spec);
  if (!pspec) return false;
  const auto it = pspec->properties.find(std::string(key));
  if (it == pspec->properties.end()) return false;
  std::string v = it->second;
  std::ranges::transform(v, v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return v == "true";
}

}  // namespace

Result<RecordedCode> Editor::begin_language_change(const program::LanguageTranslator* translator, const lang::LanguageDescription& language,
                                                   const std::string& compiler, listing::ListingModel& model, std::vector<std::string>* notes) {
  if (program_ == nullptr) return fail(Errc::Unsupported, "an archive has no language to change");
  program::Program& p = *program_;
  if (translator == nullptr && language.id != p.language_id()) return fail(Errc::InvalidArgument, "another language needs a translator");
  if (std::ranges::none_of(language.compiler_specs, [&](const lang::CompilerSpecRef& c) { return c.id == compiler; })) {
    return fail(Errc::NotFound, "language " + language.id + " has no compiler spec " + compiler);
  }
  const auto note = [&](std::string text) {
    if (notes != nullptr) notes->push_back(std::move(text));
  };
  RecordedCode code;
  // reDisassembleAllInstructions' first pass: each instruction from where it starts for its
  // prototype's own length, and its flags.
  {
    program::AddressSet set;
    const program::InstructionReader& reader = model.instruction_reader();
    for (const auto& [at, stored] : reader.all()) {
      const auto length = static_cast<std::uint64_t>(std::max(1, reader.parsed_length(stored)));
      const std::uint64_t room = at.space->max_offset() - at.offset;
      set.add(at, Address{at.space, at.offset + std::min(length - 1, room)});
      if (stored.flags != 0) code.flags[{at.space->name, at.offset}] = stored.flags;
      ++code.instructions;
    }
    for (const AddressSet::Range& r : set.ranges()) code.ranges.push_back({r.first.space->name, r.first.offset, r.last.offset});
  }
  // ProgramCompilerSpec.resetProgramOptions, for another language or another compiler spec.
  if (language.id != p.language_id() || compiler != p.compiler_spec_id()) {
    std::vector<std::string> extensions;
    for (const program::StoredOption& o : p.options()) {
      if (o.list == "Specification Extensions") extensions.push_back(o.name);
    }
    for (const std::string_view name : {"Prototype Evaluation", "Output Language"}) {
      if (auto r = remove_option("Decompiler", name); !r) return std::unexpected(r.error());
    }
    for (const std::string& name : extensions) {
      if (auto r = remove_option("Specification Extensions", name); !r) return std::unexpected(r.error());
    }
  }
  if (translator != nullptr) {
    // AddressMapDB.setLanguage: a loaded space's bases renamed, or deleted where a segmented base
    // doesn't fit the new space.
    if (writer_->find_table("ADDRESS MAP") != nullptr) {
      std::vector<Record> changed;
      auto scanned = writer_->scan("ADDRESS MAP", [&](const Record& r) {
        if (r.values.size() > 2 && r.values[2].integer != 0) return true;
        const program::AddressSpace* old_space = p.addresses().find(r.values[0].bytes);
        if (old_space == nullptr || !old_space->is_loaded() || old_space->is_overlay()) return true;
        const program::AddressSpace* now = translator->new_space(r.values[0].bytes);
        Record next = r;
        if (now != nullptr && (r.values[1].integer == 0 || now->bits > 32)) {
          if (now->name == r.values[0].bytes) return true;
          next.values[0] = string_value(now->name);
        } else if (next.values.size() > 2) {
          next.values[2].integer = 1;
        }
        changed.push_back(std::move(next));
        return true;
      });
      if (!scanned) return std::unexpected(scanned.error());
      for (const Record& r : changed) {
        if (auto w = writer_->put("ADDRESS MAP", r); !w) return std::unexpected(w.error());
      }
    }
    // OverlaySpaceDBAdapterV1.setLanguage: each overlay's base space mapped.
    if (writer_->find_table("Overlay Spaces") != nullptr) {
      std::vector<Record> changed;
      std::optional<std::string> unmapped;
      auto scanned = writer_->scan("Overlay Spaces", [&](const Record& r) {
        const std::string& base = r.values.at(1).bytes;
        if (const program::AddressSpace* there = translator->new_addresses().find(base); there != nullptr && !there->is_loaded() && there->is_memory()) return true;
        const program::AddressSpace* now = translator->new_space(base);
        if (now == nullptr) {
          unmapped = base;
          return false;
        }
        if (now->name == base) return true;
        Record next = r;
        next.values[1] = string_value(now->name);
        changed.push_back(std::move(next));
        return true;
      });
      if (!scanned) return std::unexpected(scanned.error());
      if (unmapped) return fail(Errc::Unsupported, "Failed to map old address space: " + *unmapped);
      for (const Record& r : changed) {
        if (auto w = writer_->put("Overlay Spaces", r); !w) return std::unexpected(w.error());
      }
    }
    // VariableStorageManagerDB and FunctionManagerDB.setLanguage: the storage's registers and spaces.
    const auto translate_column = [&](std::string_view table, int column) -> Result<void> {
      if (writer_->find_table(table) == nullptr) return {};
      std::vector<Record> changed;
      auto scanned = writer_->scan(table, [&](const Record& r) {
        if (static_cast<int>(r.values.size()) <= column) return true;
        const Value& v = r.values[static_cast<std::size_t>(column)];
        const program::LanguageTranslator::Storage t = translator->translate_storage(v.null ? std::nullopt : std::optional<std::string_view>(v.bytes));
        if (t.invalid) return true;
        Record next = r;
        next.values[static_cast<std::size_t>(column)] = t.text ? string_value(*t.text) : null_of(db::FieldKind::String);
        if (next.values[static_cast<std::size_t>(column)].null == v.null && (v.null || next.values[static_cast<std::size_t>(column)].bytes == v.bytes)) return true;
        changed.push_back(std::move(next));
        return true;
      });
      if (!scanned) return std::unexpected(scanned.error());
      for (const Record& r : changed) {
        if (auto w = writer_->put(table, r); !w) return w;
      }
      return {};
    };
    if (auto r = translate_column("Variable Storage", 1); !r) return std::unexpected(r.error());
    // SymbolManager.setLanguage: an external location's address in its new space.
    if (writer_->find_table("Symbols") != nullptr) {
      std::vector<Record> changed;
      std::optional<std::string> unmapped;
      auto scanned = writer_->scan("Symbols", [&](const Record& r) {
        if (r.values.size() <= 10 || r.values[10].null) return true;
        const std::optional<Address> old = translator->old_addresses().parse(r.values[10].bytes);
        if (!old || !old->valid()) return true;
        const program::AddressSpace* now = translator->new_space(old->space->name);
        if (now == nullptr || !now->is_loaded()) {
          unmapped = r.values[10].bytes;
          return false;
        }
        const std::string text = program::ghidra_address_string(Address{now, old->offset});
        if (text == r.values[10].bytes) return true;
        Record next = r;
        next.values[10] = string_value(text);
        changed.push_back(std::move(next));
        return true;
      });
      if (!scanned) return std::unexpected(scanned.error());
      if (unmapped) return fail(Errc::Internal, "Failed to map external memory address: " + *unmapped);
      for (const Record& r : changed) {
        if (auto w = writer_->put("Symbols", r); !w) return std::unexpected(w.error());
      }
    }
    if (auto r = translate_column("Function Data", 6); !r) return std::unexpected(r.error());
  }
  // ProgramRegisterContextDB.setLanguage: each base register's stored values, largest first.
  {
    const program::RegisterModel& old_registers = p.registers();
    std::vector<const program::Register*> bases;
    for (const program::Register& r : old_registers.all()) {
      if (old_registers.is_base(r)) bases.push_back(&r);
    }
    std::ranges::stable_sort(bases, [](const program::Register* a, const program::Register* b) { return a->bit_length > b->bit_length; });
    const bool reset = property_true(language, "resetContextOnUpgrade");
    for (const program::Register* old_reg : bases) {
      const std::string table = std::string(kRegisterMaps) + old_reg->name;
      if (writer_->find_table(table) == nullptr) continue;
      if (translator == nullptr) {
        // The same language, upgraded: only a context the new version says to reset goes.
        if (old_reg->context && reset) {
          note("Discarding all context for register " + old_reg->name);
          if (auto w = writer_->delete_table(table); !w) return std::unexpected(w.error());
        }
        continue;
      }
      const program::Register* now = translator->new_register(*old_reg);
      if (now == nullptr || (old_reg->context && reset)) {
        note("Discarding all context for register " + old_reg->name);
        if (auto w = writer_->delete_table(table); !w) return std::unexpected(w.error());
        continue;
      }
      const program::RegisterModel& new_registers = translator->new_registers();
      if (!now->context && new_registers.is_base(*now) && now->name == old_reg->name && now->bit_length == old_reg->bit_length) continue;
      const std::string target = std::string(kRegisterMaps) + new_registers.base(*now).name;
      if (new_registers.is_base(*now) && !translator->value_translation_required(*old_reg)) {
        if (target != table) {
          if (auto w = writer_->rename_table(table, target); !w) return std::unexpected(w.error());
        }
        continue;
      }
      // DatabaseRangeMapAdapter.setLanguage: each range's value translated into a map of its own,
      // which then takes the register's name.
      std::string temp = "TEMP_MAP";
      for (int retry = 1; writer_->find_table(std::string("Range Map - ") + temp) != nullptr; ++retry) temp = "TEMP_MAP" + std::to_string(retry);
      std::vector<std::tuple<std::int64_t, std::int64_t, std::vector<std::uint8_t>>> ranges;
      auto scanned = writer_->scan(table, [&](const Record& r) {
        const std::string& bytes = r.values.at(1).bytes;
        ranges.emplace_back(r.key.integer, r.values.at(0).integer, std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
        return true;
      });
      if (!scanned) return std::unexpected(scanned.error());
      detail::RangeMap map(*writer_, p, temp, db::FieldKind::Binary, false, [this](Address a) { return address_key(a); });
      for (const auto& [first, last, bytes] : ranges) {
        const std::optional<program::RegisterValue> value = translator->new_value(*old_reg, bytes);
        if (!value || !value->has_any_value()) continue;
        Value v;
        v.kind = db::FieldKind::Binary;
        v.bytes.assign(value->bytes().begin(), value->bytes().end());
        if (auto w = map.paint(p.decode(first), p.decode(last), v); !w) return std::unexpected(w.error());
      }
      if (auto w = writer_->delete_table(table); !w) return std::unexpected(w.error());
      if (writer_->find_table(std::string("Range Map - ") + temp) != nullptr) {
        if (auto w = writer_->rename_table(std::string("Range Map - ") + temp, target); !w) return std::unexpected(w.error());
      }
    }
  }
  // Disassembler.clearUnimplementedPcodeWarnings and clearBadInstructionErrors, everywhere.
  for (const auto& [type, category] : {std::pair<std::string_view, std::string_view>{"Warning", "Unimplemented Pcode"}, {"Error", "Bad Instruction"}}) {
    auto id = bookmark_type_id(type, false);
    if (!id) return std::unexpected(id.error());
    if (*id < 0) continue;
    const std::string table = "Bookmarks" + std::to_string(*id);
    if (writer_->find_table(table) == nullptr) continue;
    std::vector<Value> gone;
    auto scanned = writer_->scan(table, [&](const Record& r) {
      if (r.values.size() > kBookmarkCategory && r.values[kBookmarkCategory].bytes == category) gone.push_back(r.key);
      return true;
    });
    if (!scanned) return std::unexpected(scanned.error());
    for (const Value& key : gone) {
      if (auto w = writer_->erase(table, key); !w) return std::unexpected(w.error());
    }
    if (!gone.empty() && writer_->find_table(table)->record_count == 0) {
      if (auto w = writer_->delete_table(table); !w) return std::unexpected(w.error());
      if (auto w = writer_->erase(kBookmarkTypes, long_value(*id)); !w) return std::unexpected(w.error());
    }
  }
  // instAdapter.deleteAll and PrototypeManager.setLanguage.
  for (const std::string_view table : {std::string_view("Instructions"), std::string_view("Prototypes"), std::string_view("ContextTable")}) {
    if (writer_->find_table(table) == nullptr) continue;
    if (auto w = writer_->clear(table); !w) return std::unexpected(w.error());
  }
  // The Program rows, so that it opens under the new language.
  for (const auto& [key, value] : {std::pair<std::string_view, std::string>{"Language ID", language.id},
                                   {"Compiler Spec ID", compiler},
                                   {"Language Version", language.version}}) {
    Record r;
    r.key = string_value(key);
    r.values.push_back(string_value(value));
    if (auto w = writer_->put("Program", r); !w) return std::unexpected(w.error());
  }
  return code;
}

Result<void> Editor::finish_language_change(const listing::ListingModel& model, std::vector<std::string>* notes) {
  if (program_ == nullptr) return fail(Errc::Unsupported, "an archive has no language to change");
  program::Program& p = *program_;
  const compat::Profile& profile = *profile_;
  const auto organization = compat::Profile::lookup(profile.compiler_organizations, p.language_id() + "/" + p.compiler_spec_id());
  if (!organization || *organization < 0 || static_cast<std::size_t>(*organization) >= profile.organizations.size()) {
    return fail(Errc::Unsupported, "Ghidra " + std::string(profile.ghidra_version) + " has no data organization for " + p.language_id() + " with " + p.compiler_spec_id());
  }
  // ProgramDataTypeManager.languageChanged, then the pspec's fixups.
  if (auto r = store_organization(static_cast<std::size_t>(*organization), std::pair{p.language_id(), p.compiler_spec_id()}); !r) return r;
  if (auto r = touch_own_archive(); !r) return r;
  if (auto r = apply_pspec_fixups(model, notes); !r) return r;
  conventions_.reset();
  return {};
}

Result<void> Editor::apply_pspec_fixups(const listing::ListingModel& model, std::vector<std::string>* notes) {
  if (program_ == nullptr) return {};
  program::Program& p = *program_;
  const auto say = [&](std::string text) {
    if (notes != nullptr) notes->push_back(std::move(text));
  };
  auto pspec = lang::read_processor_spec(p.language().processor_spec);
  if (!pspec) return std::unexpected(pspec.error());
  const program::AddressSpace* default_space = p.addresses().default_space();
  const program::AddressSpace* data_space = p.default_data_space();
  AddressSet defined, safe;
  for (const lang::ProcessorSpecInfo::MemoryBlockSpec& spec : pspec->default_memory_blocks) {
    // MemoryBlockDefinition.fixupBlock: the block made, or checked and put right; what it can't
    // put right is a MemoryBlockException, logged, and the block isn't the processor's.
    const auto fixed = [&]() -> Result<std::variant<std::pair<Address, Address>, Refused>> {
      const auto start = p.addresses().parse(spec.start_address);
      const auto length = spec_int(spec.length);
      if (!length || *length <= 0) return Refused{spec.length + " is not a valid 'length'"};
      const auto u_length = static_cast<std::uint64_t>(*length);
      const bool overlay = spec_boolean(spec.overlay);
      std::optional<std::string> mapped_text = spec.bit_mapped_address ? spec.bit_mapped_address : spec.byte_mapped_address;
      if (mapped_text && spec.byte_mapped_address) {
        if (const std::size_t slash = mapped_text->find('/'); slash != std::string::npos) {
          if (mapped_text->substr(slash + 1) != "1:1") return fail(Errc::Unsupported, "byte mapping schemes other than 1:1 aren't done (" + spec.name + ")");
          mapped_text->resize(slash);
        }
      }
      const MemoryBlock* block = nullptr;
      for (const MemoryBlock& b : p.blocks()) {
        if (b.name == spec.name) {
          block = &b;
          break;
        }
      }
      if (block == nullptr) {
        // createBlock, its permissions after.
        say("Adding process-defined memory block: " + spec.name);
        if (!start) return Refused{"Create block failed: Invalid block address in memory block definition: " + spec.start_address};
        std::optional<Address> mapped;
        if (mapped_text) {
          mapped = p.addresses().parse(*mapped_text);
          if (!mapped) return Refused{"Create block failed: Invalid " + std::string(spec.bit_mapped_address ? "bit" : "byte") + "-mapped address in memory block definition: " + *mapped_text};
        }
        if (start->space->max_offset() - start->offset < u_length - 1) return Refused{"Create block failed: address overflow"};
        for (const MemoryBlock& existing : p.blocks()) {
          if (!overlay && existing.start.space == start->space && existing.start.offset <= start->offset + u_length - 1 && start->offset <= existing.end().offset) {
            return Refused{"Create block failed: memory conflict with " + existing.name};
          }
        }
        if (mapped) {
          if (auto r = create_mapped_block(spec.name, *start, u_length, *mapped, spec.bit_mapped_address.has_value(), overlay); !r) return std::unexpected(r.error());
        } else if (auto r = create_block(spec.name, *start, u_length, spec_boolean(spec.initialized) ? std::optional<std::uint8_t>(0) : std::nullopt, overlay); !r) {
          return std::unexpected(r.error());
        }
        if (auto r = set_block(spec.name, std::nullopt, std::nullopt, spec_flags(spec.mode)); !r) return std::unexpected(r.error());
        for (const MemoryBlock& b : p.blocks()) {
          if (b.name == spec.name) return std::pair{b.start, b.end()};
        }
        return Refused{"Create block failed"};
      }
      const std::string_view wanted_type = spec.bit_mapped_address ? "BIT_MAPPED" : spec.byte_mapped_address ? "BYTE_MAPPED" : "DEFAULT";
      if (block->type_name() != wanted_type || overlay != block->start.space->is_overlay() || block->subs.size() != 1) return Refused{"Incompatible memory block type"};
      const SubBlock& source = block->subs.front();
      if (!start) return Refused{"failed to process processor block address"};
      Address at = *start;
      if (block->start.space->is_overlay()) {
        // As Java has it: an overlay over the spec's own space is refused.
        if (block->start.space->overlay_base == start->space) return Refused{"Incompatible overlay memory block"};
        at = Address{block->start.space, start->offset};
      }
      if (mapped_text) {
        const auto mapped = p.addresses().parse(*mapped_text);
        if (!mapped) return Refused{"failed to process processor block address"};
        const bool mapped_source = source.type == SubBlock::BitMapped || source.type == SubBlock::ByteMapped;
        if (at == block->start && mapped_source && p.decode(source.long_data) == *mapped && u_length == block->length) return std::pair{block->start, block->end()};
        return Refused{std::string("inconsistent ") + (spec.bit_mapped_address ? "bit" : "byte") + "-mapped block"};
      }
      if (source.type == SubBlock::FileBytes || source.type == SubBlock::BitMapped || source.type == SubBlock::ByteMapped) {
        return Refused{"unsupported file or memory-mapped block"};
      }
      if (at != block->start) return Refused{"inconsistent block start address: " + program::ghidra_address_string(at) + " / " + program::ghidra_address_string(block->start)};
      const std::string name = block->name;
      const Address first = block->start;
      const std::uint8_t flags = block->flags;
      if (u_length > block->length) {
        // Memory.createBlock(block, name.exp, end+1, more) and join, the name kept.
        say("Expanding processor defined memory block from " + std::to_string(block->length) + "-bytes to " + std::to_string(u_length) + "-bytes: " + name);
        const Address next{block->start.space, block->end().offset + 1};
        const bool initialized = block->initialized();
        if (block->end().offset == block->start.space->max_offset()) return Refused{"block adjustment failed: address overflow"};
        if (auto r = create_block(name + ".exp", next, u_length - block->length, initialized ? std::optional<std::uint8_t>(0) : std::nullopt, false); !r) {
          return Refused{"block adjustment failed: " + r.error().message};
        }
        if (auto r = set_block(name + ".exp", std::nullopt, std::nullopt, flags); !r) return std::unexpected(r.error());
        if (auto r = join_blocks_at(first, next); !r) return std::unexpected(r.error());
        bool named = false;
        for (const MemoryBlock& b : p.blocks()) {
          if (b.start == first) named = b.name == name;
        }
        if (!named) {
          if (auto r = set_block_at(first, name, std::nullopt, std::nullopt, std::nullopt); !r) return std::unexpected(r.error());
        }
      } else if (u_length < block->length) {
        say("Ignored processor block size reduction: " + name);
      }
      const std::uint8_t wanted = static_cast<std::uint8_t>((flags & ~(MemoryBlock::Read | MemoryBlock::Write | MemoryBlock::Execute | MemoryBlock::Volatile)) | spec_flags(spec.mode));
      if (wanted != flags) {
        if (auto r = set_block_flags(first, wanted); !r) return std::unexpected(r.error());
        say("Updated processor block access mode (" + spec.mode.value_or("rw") + "): " + name);
      }
      for (const MemoryBlock& b : p.blocks()) {
        if (b.start == first) return std::pair{b.start, b.end()};
      }
      return Refused{"block adjustment failed"};
    }();
    if (!fixed) return std::unexpected(fixed.error());
    if (const auto* refused = std::get_if<Refused>(&*fixed)) {
      say("Failed to create or fixup processor defined memory block '" + spec.name + "': " + refused->why);
      continue;
    }
    const auto& [first, last] = std::get<std::pair<Address, Address>>(*fixed);
    defined.add(first, last);
    if (first.space != default_space && first.space != data_space) safe.add(first, last);
  }
  // The default labels in the processor's blocks: kept where the spec has them, an imported one
  // elsewhere in them removed, a missing one made.
  const program::SymbolTable& symbols = model.symbols();
  std::set<std::int64_t> good;
  Address next;
  for (const lang::ProcessorSpecInfo::VolatileSymbol& s : pspec->default_symbols) {
    Address at = next;
    if (s.address != "next") at = p.addresses().parse(s.address).value_or(Address{});
    if (!at.valid()) continue;
    next = Address{at.space, at.offset + static_cast<std::uint64_t>(std::max(s.size, 0))};
    if (!defined.contains(at)) continue;
    bool existing = false;
    std::vector<std::int64_t> moved;
    for (const program::Symbol& sym : symbols.all()) {
      if (sym.parent != 0 || sym.stored_name != s.name || sym.type != symbols.label_type) continue;
      if (sym.address == at) {
        existing = true;
        good.insert(sym.id);
      } else if (sym.source == symbols.imported_source && sym.address.valid() && defined.contains(sym.address)) {
        moved.push_back(sym.id);
      }
    }
    for (const std::int64_t id : moved) {
      if (auto r = remove_symbol(id); !r) return std::unexpected(r.error());
    }
    if (!existing) {
      auto made = create_label(at, s.name, 0, imported_source());
      if (!made) return std::unexpected(made.error());
      good.insert(*made);
    }
  }
  // Imported labels the processor no longer defines, in its blocks outside the default spaces.
  if (!safe.empty()) {
    std::vector<std::int64_t> gone;
    for (const program::Symbol& sym : symbols.all()) {
      if (sym.type == symbols.label_type && sym.source == symbols.imported_source && sym.address.valid() && safe.contains(sym.address) && !good.contains(sym.id)) {
        gone.push_back(sym.id);
      }
    }
    for (const std::int64_t id : gone) {
      if (auto r = remove_symbol(id); !r) return std::unexpected(r.error());
    }
  }
  return {};
}

}  // namespace geryon::edit
