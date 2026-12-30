// ElfDefaultGotPltMarkup: the GOT's entries as pointers, and the PLT disassembled, its symbols
// made thunks of external functions.

#include <algorithm>
#include <map>

#include "../items.hh"
#include "elf_builder.hh"

namespace geryon::loaders::elf {

using changeset::Value;

namespace {

constexpr std::string_view kPltHead = "__PLT_HEAD";
constexpr int kMaxPltEntry = 32, kMinPltEntry = 8, kPltSampleThreshold = 10;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

class GotPltMarkup {
 public:
  explicit GotPltMarkup(Builder& b) : b_(b), elf_(b.elf()) {}

  void process() {
    if (elf_.e_shnum == 0) {
      process_dynamic_plt_got(DT_PLTGOT, DT_JMPREL);
    } else {
      process_got_sections();
      process_plt_section();
    }
  }

 private:
  void process_got_sections() {
    // memory.getBlocks(): in address order.
    std::vector<std::pair<Addr, BlockInfo>> blocks;
    for (const BlockInfo& block : b_.sink().blocks()) {
      if (const auto start = b_.parse(block.start.space + ":" + hex(block.start.offset))) blocks.emplace_back(*start, block);
    }
    std::ranges::stable_sort(blocks, [](const auto& x, const auto& y) { return x.first < y.first; });
    for (const auto& [start_at, block] : blocks) {
      if (!block.name.starts_with(".got") || !block.initialized) continue;
      const std::optional<Addr> start = start_at;
      // Read-only, which it isn't, but which helps analysis.
      b_.apply("block_flags", {{"address", Value::text(start->text())}, {"flags", Value::integer(block.flags & ~detail::kWrite)}});
      process_got(*start, start->add(static_cast<std::int64_t>(block.length) - 1));
    }
  }

  void process_got(const Addr& start, const Addr& end) {
    const auto block = b_.block_at(start);
    if (!block || !block->initialized) return;
    // getDataAt: none at an instruction or inside data; undefined where there's nothing.
    if (const auto unit = b_.sink().unit_containing(start.value())) {
      if (unit->instruction || !(unit->start == start.value())) return;
      if (!unit->data_type || !unit->data_type->starts_with("undefined")) return;  // marked up before
    }
    // The first entry often holds _DYNAMIC's address, without a relocation of its own.
    const DynamicTable* dynamic = elf_.dynamic_table();
    const std::int64_t adjustment = b_.image_base_adjustment();
    if (dynamic != nullptr && adjustment != 0) {
      try {
        std::int64_t first = b_.original_value(start, false);
        if (first == dynamic->address_offset) {
          first += adjustment;
          const int size = elf_.is_64bit() ? 8 : 4;
          b_.add_artificial_relocation(start, size);
          write(start, static_cast<std::uint64_t>(first), size);
        }
      } catch (const IoError& e) {
        b_.log("Failed to process first GOT entry at " + start.shown() + ": " + e.what());
      }
    }
    try {
      const int pointer = b_.pointer_size();
      std::int64_t remaining = static_cast<std::int64_t>(end.offset - start.offset) + 1;
      std::int64_t offset = 0;
      while (remaining >= pointer) {
        const auto at = start.add_no_wrap(offset);
        if (!at) throw IoError("Address Overflow");
        if (!create_pointer(*at, pointer)) break;
        remaining -= pointer;
        offset += pointer;
      }
    } catch (const IoError& e) {
      b_.log("Failed to process GOT at " + start.shown() + ": " + e.what());
    }
  }

  void process_plt_section() {
    constexpr int kAssumedHeadSize = 16;
    if (elf_.is_relocatable()) return;  // no PLT
    const auto block = b_.block_named(".plt");
    if (!block || (block->flags & detail::kExecute) == 0 || !block->initialized || block->length <= static_cast<std::uint64_t>(kAssumedHeadSize)) return;
    int skip = kAssumedHeadSize;
    if (elf_.e_machine == EM_ARM || elf_.e_machine == EM_AARCH64) skip = 0;  // no pointers at its start
    const auto start = b_.parse(block->start.space + ":" + hex(block->start.offset));
    if (!start) return;
    process_linkage_table(".plt", start->add(skip), start->add(static_cast<std::int64_t>(block->length) - 1));
  }

  struct PltGotSymbol {
    const Symbol* symbol;
    std::int64_t offset;
  };

  void process_dynamic_plt_got(int plt_got_type, int rel_type) {
    const DynamicTable* dynamic = elf_.dynamic_table();
    if (dynamic == nullptr || !dynamic->contains(plt_got_type) || !dynamic->contains(rel_type)) return;
    const program::AddressSpace& space = b_.default_space();
    const std::int64_t adjustment = b_.image_base_adjustment();
    const auto address = [&](std::int64_t offset) { return Addr{space.name, static_cast<std::uint64_t>(offset), &space}; };
    try {
      const std::int64_t table_address = elf_.adjust_for_prelink(*dynamic->value(rel_type));
      const ProgramHeader* load = elf_.program_load_header_containing(table_address);
      if (load == nullptr || load->invalid_offset()) return;
      const RelocationTable* table = elf_.relocation_table_at(load->offset_of(table_address));
      if (table == nullptr || table->symbols == nullptr) return;
      const std::int64_t plt_got = elf_.adjust_for_prelink(*dynamic->value(plt_got_type));
      const Addr got_start = address(plt_got + adjustment);
      std::vector<PltGotSymbol> symbols;
      for (const Relocation& r : table->relocations) {
        const auto index = static_cast<std::size_t>(r.symbol_index());
        if (index >= table->symbols->symbols.size()) throw IoError("Index " + std::to_string(index) + " out of bounds");
        symbols.push_back({&table->symbols->symbols[index], r.r_offset});
      }
      std::ranges::stable_sort(symbols, [](const PltGotSymbol& x, const PltGotSymbol& y) { return static_cast<std::uint64_t>(x.offset) < static_cast<std::uint64_t>(y.offset); });
      if (symbols.empty()) throw IoError("Index -1 out of bounds for length 0");
      const Addr got_end = address(symbols.back().offset + adjustment);
      process_got(got_start, got_end);

      // The first two GOT entries' original values point into the PLT: at its head, both, or at
      // two entries, which gives their spacing.
      const auto count = static_cast<std::int64_t>(symbols.size());
      std::optional<Addr> plt1, plt2;
      for (const PltGotSymbol& s : symbols) {
        const std::int64_t original = b_.original_value(address(s.offset + adjustment), true);
        if (original == 0) return;  // not what a PLT GOT entry holds
        if (!plt1) {
          plt1 = address(original + adjustment);
        } else {
          plt2 = address(original + adjustment);
          break;
        }
      }
      if (!plt2) return;
      std::int64_t spacing = static_cast<std::int64_t>(plt2->offset - plt1->offset);
      if (spacing < 0 || spacing > kMaxPltEntry || spacing % 2 != 0) return;
      Addr min_search;
      std::int64_t search_spacing = 0;
      std::optional<Addr> first_entry;
      if (spacing == 0) {
        // Both at the head: its function, the spacing still to find.
        if (b_.create_one_byte_function(std::nullopt, *plt1, false)) {
          const auto primary = b_.sink().primary_symbol(plt1->value());
          if (primary && primary->source == "DEFAULT") {
            b_.apply("rename", {{"address", Value::text(plt1->text())}, {"name", Value::text(primary->name)}, {"new_name", Value::text(std::string(kPltHead))}},
                     changeset::Source::Analysis);
          }
        }
        min_search = plt1->add(1);
        search_spacing = kMinPltEntry;
      } else {
        first_entry = plt1;
        min_search = plt1->add(-(spacing - 1));
        search_spacing = spacing;
      }
      const Addr max_search = min_search.add(count * search_spacing);
      // The symbols in the PLT: where its first entry starts, and the spacing if it isn't known.
      std::optional<Addr> first_symbol, last_symbol;
      std::int64_t discovered = INT64_MAX;
      std::map<std::int64_t, int> counts;
      for (const AddressValue& v : b_.sink().symbol_addresses(min_search.value(), Addr{space.name, space.max_offset(), &space}.value())) {
        const Addr a{v.space, v.offset, &space};
        if (a.offset > max_search.offset) break;
        for (const ProgramSink::SymbolInfo& s : b_.sink().symbols_at(v)) {
          if (s.source == "DEFAULT") continue;
          if (!first_symbol) first_symbol = a;
          if (spacing == 0) {
            if (last_symbol) {
              const std::int64_t gap = static_cast<std::int64_t>(a.offset - last_symbol->offset);
              if (gap > kMaxPltEntry) {
                last_symbol.reset();
                continue;
              }
              const int n = ++counts[gap];
              discovered = std::min(discovered, gap);
              if (n == kPltSampleThreshold) goto sampled;
            }
            last_symbol = a;
          }
        }
      }
    sampled:
      if (spacing == 0) {
        if (discovered == INT64_MAX || counts[discovered] == 1) return;
        spacing = discovered;
      }
      if (first_symbol) {
        std::int64_t index = 0, found = -1;
        for (const PltGotSymbol& s : symbols) {
          if (b_.symbol_address(*s.symbol) == first_symbol) {
            found = index;
            break;
          }
          ++index;
        }
        if (found >= 0) first_entry = first_symbol->add(-(found * spacing));
      }
      if (!first_entry) return;
      process_linkage_table("PLT", *first_entry, first_entry->add(spacing * count - 1));
    } catch (const IoError& e) {
      const compat::ElfType* t = elf_.dynamic_type(plt_got_type);
      b_.log("Failed to process " + std::string(t != nullptr ? t->name : "?") + ": " + e.what());
    }
  }

 public:
  void process_linkage_table(const std::string& name, const Addr& first, const Addr& last) {
    try {
      // Disassembled to show what relocations leave unreachable, unless addresses carry a code mode.
      if (!b_.language().registers().find("LowBitCodeMode")) disassemble(first, last);
      const int count = convert_symbols_to_external_functions(first, last);
      if (count > 0) b_.log("Converted " + std::to_string(count) + " " + name + " section symbols to external thunks");
    } catch (const IoError& e) {
      b_.log("Failed to process " + name + " at " + first.shown() + ": " + e.what());
    }
  }

 private:
  void disassemble(const Addr& first, const Addr& last) {
    // Disassembler.disassemble from the first address left, flows followed, until nothing is.
    std::vector<std::pair<std::uint64_t, std::uint64_t>> left{{first.offset, last.offset}};
    while (!left.empty()) {
      const Addr at{first.space, left.front().first, first.base};
      auto made = b_.try_apply("disassemble", {{"address", Value::text(at.text())}});
      std::vector<std::pair<std::uint64_t, std::uint64_t>> done;
      if (made && made->as_list() != nullptr) {
        for (const Value& range : *made->as_list()) {
          const auto* pair = range.as_list();
          if (pair == nullptr || pair->size() != 2) continue;
          const auto a = b_.parse(*(*pair)[0].as_text()), z = b_.parse(*(*pair)[1].as_text());
          if (a && z && a->space == first.space) done.emplace_back(a->offset, z->offset);
        }
      }
      if (done.empty()) {
        // Nothing: the error bookmark it left goes, as parts of a PLT are often empty.
        (void)b_.try_apply("remove_bookmark", {{"address", Value::text(at.text())}, {"type", Value::text("Error")}, {"category", Value::text("Bad Instruction")}});
        break;
      }
      for (const auto& [a, z] : done) {
        std::vector<std::pair<std::uint64_t, std::uint64_t>> next;
        for (const auto& [x, y] : left) {
          if (z < x || a > y) {
            next.emplace_back(x, y);
            continue;
          }
          if (x < a) next.emplace_back(x, a - 1);
          if (z < y) next.emplace_back(z + 1, y);
        }
        left = std::move(next);
      }
    }
  }

  int convert_symbols_to_external_functions(const Addr& first, const Addr& last) {
    std::vector<Addr> at;
    for (const AddressValue& v : b_.sink().symbol_addresses(first.value(), last.value())) {
      const auto primary = b_.sink().primary_symbol(v);
      if (!primary || primary->source == "DEFAULT") continue;  // dynamic labels, default thunks
      // getDataAt: anything but an instruction there (or inside data) holds data.
      const auto unit = b_.sink().unit_containing(v);
      if (!unit || !unit->instruction || !(unit->start == v)) continue;
      at.push_back(Addr{v.space, v.offset, first.base});
    }
    for (const Addr& a : at) {
      const auto primary = b_.sink().primary_symbol(a.value());
      if (primary) b_.create_external_function_linkage(primary->name, a, std::nullopt);
    }
    return static_cast<int>(at.size());
  }

  /// createPointer: a pointer there, its reference kept only where it's to something.
  bool create_pointer(const Addr& at, int size) {
    const auto block = b_.block_at(at);
    if (!block || !block->initialized) return false;
    const auto unit = b_.sink().unit_containing(at.value());
    const bool there = unit && !unit->instruction && unit->start == at.value() && unit->data_path == "/pointer";
    if (!there) {
      if (unit && !unit->instruction && unit->start == at.value()) {
        b_.apply("clear", {{"address", Value::text(at.text())}, {"end", Value::text(at.add(size - 1).text())}});
      }
      if (auto made = b_.listing_create_data(at, "pointer"); !made) throw IoError(made.error().message);
    }
    if (valid_pointer(at, size)) {
      // setConstant: never for .got blocks, which are read-only now.
      if ((block->flags & detail::kWrite) != 0 && !block->name.starts_with(".got")) {
        b_.apply("data_setting", {{"address", Value::text(at.text())}, {"name", Value::text("mutability")}, {"value", Value::integer(2)}});
      }
    } else {
      b_.apply("ref_clear_from", {{"from", Value::text(at.text())}});
    }
    return true;
  }

  /// isValidPointer: to memory, or to a symbol of its own.
  bool valid_pointer(const Addr& at, int size) {
    const auto v = b_.read_unsigned(at, size);
    if (!v) return false;
    // PointerDataType.getAddressValue: in the pointer's own space (a Harvard data space's, say).
    const Addr to = b_.truncated(at.base != nullptr && !at.overlay() ? *at.base : b_.default_space(), *v);
    if (b_.block_at(to)) return true;
    const auto primary = b_.sink().primary_symbol(to.value());
    return primary && primary->source != "DEFAULT";
  }

  void write(const Addr& at, std::uint64_t value, int size) {
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size));
    for (int i = 0; i < size; ++i) bytes[static_cast<std::size_t>(elf_.big_endian() ? size - 1 - i : i)] = static_cast<std::uint8_t>(value >> (8 * i));
    if (auto r = b_.try_apply("write_bytes", {{"address", Value::text(at.text())}, {"hex", Value::bytes(std::move(bytes))}}); !r) throw IoError(r.error().message);
  }

  Builder& b_;
  const Header& elf_;
};

}  // namespace

void Builder::process_default_got_plt() { GotPltMarkup(*this).process(); }

void Builder::process_linkage_table(const std::string& name, const Addr& first, const Addr& last) { GotPltMarkup(*this).process_linkage_table(name, first, last); }

}  // namespace geryon::loaders::elf
