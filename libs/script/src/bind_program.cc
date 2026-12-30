// gy.Program, its memory and its memory blocks.

#include <algorithm>
#include <deque>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <nanobind/stl/optional.h>
#include <nanobind/stl/string.h>
#include <nanobind/stl/tuple.h>
#include <nanobind/stl/vector.h>

#include "bindings.hh"
#include "geryon/analysis/pic.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/classes.hh"
#include "geryon/analysis/pdb_load.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/copy/checksums.hh"
#include "errors.hh"
#include "host.hh"
#include "geryon/program/symbols.hh"
#include "geryon/program/search.hh"

namespace geryon::script::detail {

namespace {

/// What the Load PDB sheet's search finds for the program: the store and the search locations of
/// the settings, the program's "Search untrusted symbol servers".
std::vector<analysis::PdbFound> pdb_candidates(const program::Program& program, bool ignore_age, bool ignore_guid, bool local_only) {
  const settings::Store& store = *unwrap(Host::get().store());
  std::vector<std::string> search = store.get(analysis::keys::pdb_symbol_search);
  std::erase(search, std::string());
  const bool untrusted = program.option("Analyzers", "PDB Universal.Search untrusted symbol servers") == "true";
  return analysis::find_pdb_files(program, store.get(analysis::keys::pdb_symbol_storage), search, untrusted, ignore_age, ignore_guid, local_only);
}

nb::dict pdb_found_dict(const analysis::PdbFound& f) {
  nb::dict out;
  out["file"] = nb::str(f.file.string().c_str());
  out["location"] = nb::str(f.location.c_str());
  out["id"] = nb::str(f.unique_id.c_str());
  out["age"] = f.age;
  out["match"] = nb::str(f.match.c_str());
  out["compressed"] = f.compressed;
  return out;
}

}  // namespace

namespace {

/// The most one read asks for: what the listing's reader takes.
constexpr std::uint64_t kLargestRead = std::uint64_t{1} << 30;

[[nodiscard]] const program::MemoryBlock& block_of(const PyBlock& b) {
  (void)b.view->live();
  for (const program::MemoryBlock& block : b.view->program->blocks()) {
    if (block.id == b.id) return block;
  }
  raise_error("NotFound", "the memory block is gone");
}

}  // namespace

std::pair<program::Address, program::Address> block_range(const PyBlock& block) {
  const program::MemoryBlock& b = block_of(block);
  return {b.start, b.end()};
}

namespace {

/// p.memory.search(): the matches as they are asked for, found a batch at a time so that a
/// pattern that is everywhere costs what is read of it, not all of memory at once.
struct MemorySearch {
  ViewPtr view;
  program::BytePattern pattern;
  std::uint64_t align = 1;
  std::vector<program::AddressSet::Range> ranges;  ///< where is still to be looked, in order
  std::size_t range = 0;
  std::deque<program::Address> found;
};

constexpr std::size_t kSearchBatch = 1024;
/// How much is read between looks for an interrupt: a pattern that is nowhere in a large program
/// is a long search, and Ctrl+C should end it.
constexpr std::uint64_t kSearchPiece = std::uint64_t{16} << 20;

/// The next match, or nothing when there is no more.
[[nodiscard]] std::optional<program::Address> next_match(MemorySearch& search) {
  const program::ByteMatcher matcher = [&](std::span<const std::uint8_t> bytes, std::size_t from) -> std::optional<std::pair<std::size_t, std::size_t>> {
    const auto at = search.pattern.find(bytes, from);
    if (!at) return std::nullopt;
    return std::pair{*at, search.pattern.size()};
  };
  while (search.found.empty() && search.range < search.ranges.size()) {
    {
      // Ctrl+C, or the application's cancel, ends it between pieces, as it ends a decompile.
      const NoSync holding;  // looking for signals can run Python
      if (PyErr_CheckSignals() != 0) throw nb::python_error();
      if (Host::get().cancel_requested()) {
        PyErr_SetNone(PyExc_KeyboardInterrupt);
        throw nb::python_error();
      }
    }
    (void)search.view->live();
    program::AddressSet::Range& here = search.ranges[search.range];
    // A piece of the range at a time. A match may run past the piece's end: that much more is
    // read, and the matches taken are those that start in the piece.
    const std::uint64_t piece_last = here.last.offset - here.first.offset < kSearchPiece ? here.last.offset : here.first.offset + kSearchPiece - 1;
    const std::uint64_t over = search.pattern.size() - 1;
    const std::uint64_t read_last = here.last.offset - piece_last < over ? here.last.offset : piece_last + over;
    program::SearchScope scope;
    scope.set.emplace();
    scope.set->add(here.first, {here.first.space, read_last});
    const std::vector<program::MemoryMatch> matches = program::search_memory(*search.view->program, matcher, scope, kSearchBatch);
    std::uint64_t seen_to = piece_last;  // every match that starts at or before this has been found
    if (matches.size() == kSearchBatch && matches.back().address.offset < piece_last) seen_to = matches.back().address.offset;
    for (const program::MemoryMatch& match : matches) {
      if (match.address.offset > seen_to) break;
      if (match.address.offset % search.align == 0) search.found.push_back(match.address);
    }
    if (seen_to >= here.last.offset) {
      ++search.range;
    } else {
      here.first = {here.first.space, seen_to + 1};
    }
  }
  if (search.found.empty()) return std::nullopt;
  const program::Address next = search.found.front();
  search.found.pop_front();
  return next;
}

/// `size` bytes from `a`, all of them or gy.NotFound.
[[nodiscard]] std::vector<std::uint8_t> read(const ViewPtr& view, const program::Address& a, std::uint64_t size) {
  if (size > kLargestRead) throw nb::value_error("one read takes at most 1 GiB");
  std::vector<std::uint8_t> bytes = view->live().bytes(a, static_cast<int>(size));
  if (bytes.size() != size) {
    raise_error("NotFound", "no bytes at " + address_text(program::Address{a.space, a.offset + bytes.size()}) + ": it isn't initialized memory (" +
                                std::to_string(bytes.size()) + " of " + std::to_string(size) + " bytes read)");
  }
  return bytes;
}

/// What a block's own ops find it by: where it starts.
[[nodiscard]] changeset::Value::Object at_block(const PyBlock& b) { return {{"address", address_field(block_of(b).start)}}; }

void set_block_text(const PyBlock& b, const char* key, const std::string& text) {
  changeset::Value::Object fields = at_block(b);
  fields.emplace_back(key, text_field(text));
  (void)write(b.view, "block_set_at", std::move(fields));
}

void set_permission(const PyBlock& b, std::uint8_t bit, bool on) {
  const program::MemoryBlock& block = block_of(b);
  const std::uint8_t flags = on ? static_cast<std::uint8_t>(block.flags | bit) : static_cast<std::uint8_t>(block.flags & ~bit);
  changeset::Value::Object fields = at_block(b);
  fields.emplace_back("flags", changeset::Value::integer(flags));
  (void)write(b.view, "block_set_at", std::move(fields));
}

/// The name an op that goes by name finds this block by: it has to be the only one of it.
[[nodiscard]] std::string only_name(const PyBlock& b, const char* what) {
  const program::MemoryBlock& block = block_of(b);
  int same = 0;
  for (const program::MemoryBlock& other : b.view->program->blocks()) same += other.name == block.name ? 1 : 0;
  if (same > 1) throw nb::value_error((std::to_string(same) + " memory blocks are called " + block.name + ": give this one a name of its own (block.name = …) to " + what + " it").c_str());
  return block.name;
}

/// The block that starts at an address, or the last of a name (an overlay's is in a space of its own).
[[nodiscard]] PyBlock block_made(const ViewPtr& view, const program::Address& start, const std::string& name) {
  (void)view->live();
  const program::MemoryBlock* found = nullptr;
  for (const program::MemoryBlock& block : view->program->blocks()) {
    if (block.name == name && (found == nullptr || block.start == start)) found = &block;
  }
  if (found == nullptr) raise_error("Error", "the block " + name + " was made, and can't be found");
  return {view, found->id};
}

[[nodiscard]] nb::bytes as_bytes(const std::vector<std::uint8_t>& bytes) { return nb::bytes(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }

[[nodiscard]] std::uint64_t read_number(const ViewPtr& view, nb::handle address, int size) {
  const std::vector<std::uint8_t> bytes = read(view, to_address(view, address), static_cast<std::uint64_t>(size));
  std::uint64_t value = 0;
  for (int i = 0; i < size; ++i) {
    const std::uint8_t byte = bytes[static_cast<std::size_t>(view->program->big_endian() ? i : size - 1 - i)];
    value = (value << 8) | byte;
  }
  return value;
}

}  // namespace

namespace {

/// A recovered class as gy gives it (p.classes(), p.recover_classes()).
nb::dict class_dict(const ViewPtr& view, const analysis::ClassInfo& c) {
  const listing::ListingModel& model = view->live();
  const auto path_of = [&](std::int64_t ns) -> nb::object {
    const program::Symbol* s = model.symbols().find(ns);
    return s != nullptr ? nb::object(nb::str(model.symbols().path(*s).c_str())) : nb::none();
  };
  nb::dict d;
  d["namespace"] = c.ns;
  d["name"] = c.name;
  d["path"] = c.path;
  d["structure"] = c.structure.empty() ? nb::none() : nb::object(nb::str(c.structure.c_str()));
  d["descriptor"] = c.descriptor ? nb::cast(PyAddress{view, *c.descriptor}) : nb::none();
  nb::list parents;
  for (std::size_t i = 0; i < c.parents.size(); ++i) {
    nb::dict parent;
    parent["namespace"] = c.parents[i];
    parent["path"] = path_of(c.parents[i]);
    parent["virtual"] = i < c.virtual_parents.size() && c.virtual_parents[i];
    parents.append(parent);
  }
  d["parents"] = parents;
  d["inheritance"] = c.virtual_inheritance ? "virtual" : c.multiple_inheritance ? "multiple" : c.single_inheritance ? "single" : "none";
  nb::list vftables;
  for (const analysis::ClassVftable& v : c.vftables) {
    nb::dict vd;
    vd["address"] = PyAddress{view, v.address};
    vd["structure"] = v.structure.empty() ? nb::none() : nb::object(nb::str(v.structure.c_str()));
    nb::list slots;
    for (const std::optional<program::Address>& slot : v.slots) slots.append(slot ? nb::cast(PyAddress{view, *slot}) : nb::none());
    vd["slots"] = slots;
    vftables.append(vd);
  }
  d["vftables"] = vftables;
  nb::list roles;
  for (const analysis::ClassRole& r : c.roles) {
    nb::dict rd;
    rd["function"] = PyAddress{view, r.function};
    rd["role"] = r.role;
    rd["step"] = r.step;
    rd["reason"] = r.reason;
    rd["variant"] = r.variant.empty() ? nb::none() : nb::cast(r.variant);
    nb::list links;
    for (const program::Address a : r.links) links.append(PyAddress{view, a});
    rd["links"] = links;
    roles.append(rd);
  }
  d["roles"] = roles;
  return d;
}

}  // namespace

void bind_program(nb::module_& m) {
  m.def(
      "_address_set",
      [](const PyProgram& p, const std::vector<std::tuple<std::string, std::uint64_t, std::uint64_t>>& ranges) {
        (void)p.view->live();
        PyAddressSet out{p.view, {}};
        for (const auto& [space, first, last] : ranges) {
          const program::AddressSpace* in = p.view->program->addresses().find(space);
          if (in == nullptr) raise_error("NotFound", "this program has no address space " + space);
          out.set.add(program::Address{in, first}, program::Address{in, last});
        }
        return out;
      },
      nb::arg("program"), nb::arg("ranges"), "An address set of a program from its ranges, each (space, first, last): for the application's own use.");
  nb::class_<PyBlock>(m, "MemoryBlock",
                      "A block of a program's memory.\n\n"
                      "    >>> for b in p.memory.blocks:\n"
                      "    ...     print(b.name, b.start, b.size, \"x\" if b.execute else \"-\")")
      .def_prop_rw("name", [](const PyBlock& b) { return block_of(b).name; }, [](PyBlock& b, const std::string& name) { set_block_text(b, "name", name); }, "Its name: ``'.text'``. It can be set.")
      .def_prop_ro("start", [](const PyBlock& b) { return PyAddress{b.view, block_of(b).start}; }, "Its first address.")
      .def_prop_ro("end", [](const PyBlock& b) { return PyAddress{b.view, block_of(b).end()}; }, "Its last address, which is part of it.")
      .def_prop_ro("size", [](const PyBlock& b) { return block_of(b).length; }, "Its length in bytes.")
      .def_prop_rw(
          "read", [](const PyBlock& b) { return (block_of(b).flags & program::MemoryBlock::Read) != 0; }, [](PyBlock& b, bool on) { set_permission(b, program::MemoryBlock::Read, on); },
          "Whether it is readable. It can be set.")
      .def_prop_rw(
          "write", [](const PyBlock& b) { return (block_of(b).flags & program::MemoryBlock::Write) != 0; }, [](PyBlock& b, bool on) { set_permission(b, program::MemoryBlock::Write, on); },
          "Whether it is writable. It can be set.")
      .def_prop_rw(
          "execute", [](const PyBlock& b) { return (block_of(b).flags & program::MemoryBlock::Execute) != 0; },
          [](PyBlock& b, bool on) { set_permission(b, program::MemoryBlock::Execute, on); }, "Whether it is executable. It can be set.")
      .def_prop_rw(
          "volatile", [](const PyBlock& b) { return (block_of(b).flags & program::MemoryBlock::Volatile) != 0; },
          [](PyBlock& b, bool on) { set_permission(b, program::MemoryBlock::Volatile, on); }, "Whether it is marked volatile. It can be set.")
      .def_prop_ro("initialized", [](const PyBlock& b) { return block_of(b).initialized(); }, "Whether it has bytes.")
      .def_prop_ro("is_mapped", [](const PyBlock& b) { return block_of(b).mapped(); }, "Whether its bytes are another range's: a byte-mapped or a bit-mapped block.")
      .def_prop_ro("is_overlay", [](const PyBlock& b) { return block_of(b).start.space->is_overlay(); },
                   "Whether it is an overlay: in an address space of its own, over addresses that have other bytes.")
      .def_prop_ro("type", [](const PyBlock& b) { return std::string(block_of(b).type_name()); }, "``'DEFAULT'``, ``'BIT_MAPPED'`` or ``'BYTE_MAPPED'``.")
      .def_prop_rw(
          "comment", [](const PyBlock& b) { return block_of(b).comment; }, [](PyBlock& b, const std::optional<std::string>& comment) { set_block_text(b, "comment", comment.value_or("")); },
          nb::for_setter(nb::arg("comment").none()), "Its comment, or None. It can be set.")
      .def_prop_rw(
          "source", [](const PyBlock& b) { return block_of(b).source; }, [](PyBlock& b, const std::optional<std::string>& source) { set_block_text(b, "source", source.value_or("")); },
          nb::for_setter(nb::arg("source").none()), "Where it came from, as the loader recorded it, or None. It can be set.")
      .def(
          "split",
          [](PyBlock& b, nb::handle address) {
            const program::Address at = to_address(b.view, address);
            const program::MemoryBlock& block = block_of(b);
            if (at.space != block.start.space || at <= block.start || at > block.end()) throw nb::value_error("a block is split at an address inside it, past its start");
            (void)write(b.view, "block_split_at", {{"address", address_field(at)}});
            const program::MemoryBlock* second = b.view->program->block_at(at);
            if (second == nullptr) raise_error("Error", "the block was split, and its second part can't be found");
            return PyBlock{b.view, second->id};
          },
          nb::arg("address").none(), "Splits the block in two at an address, which starts the second, and gives the second (named ``name.split``).")
      .def(
          "join",
          [](PyBlock& b, const PyBlock& other) {
            if (other.view != b.view) throw nb::value_error("the other block is another program's");
            changeset::Value::Object fields = at_block(b);
            fields.emplace_back("other", address_field(block_of(other).start));
            (void)write(b.view, "block_join_at", std::move(fields));
          },
          nb::arg("other"), "Joins the block with the one right after it (or right before), of the same kind: this one is what is left.")
      .def(
          "move",
          [](PyBlock& b, nb::handle to) {
            (void)write(b.view, "block_move", {{"name", text_field(only_name(b, "move"))}, {"to", address_field(to_address(b.view, to))}});
          },
          nb::arg("to").none(), "Moves the block to start at another address, with what is defined in it.")
      .def(
          "initialize",
          [](PyBlock& b, int fill) {
            if (fill < 0 || fill > 255) throw nb::value_error("a fill is a byte: 0 to 255");
            changeset::Value::Object fields = at_block(b);
            fields.emplace_back("fill", changeset::Value::integer(fill));
            (void)write(b.view, "block_initialize", std::move(fields));
          },
          nb::arg("fill") = 0, "Gives a block that has no bytes bytes, all of one value.")
      .def("delete", [](PyBlock& b) { (void)write(b.view, "block_remove", {{"name", text_field(only_name(b, "remove"))}}); }, "Removes the block, with what is defined in it.")
      .def("__contains__",
           [](const PyBlock& b, nb::handle value) {
             const program::MemoryBlock& block = block_of(b);
             const program::Address a = to_address(b.view, value);
             return a.space == block.start.space && a >= block.start && a <= block.end();
           }, nb::arg("other").none())
      .def("__eq__",
           [](const PyBlock& b, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyBlock>(other)) return nb::borrow(Py_NotImplemented);
             const PyBlock& o = nb::cast<const PyBlock&>(other);
             return nb::bool_(b.view == o.view && b.id == o.id);
           }, nb::arg("other").none())
      .def("__hash__", [](const PyBlock& b) -> Py_hash_t { return PyObject_Hash(nb::make_tuple(reinterpret_cast<std::uintptr_t>(b.view.get()), b.id).ptr()); })
      .def("__repr__", [](const PyBlock& b) {
        const program::MemoryBlock& block = block_of(b);
        return "<MemoryBlock " + block.name + " " + address_text(block.start) + "-" + address_text(block.end()) + ">";
      });

  nb::class_<PyMemory>(m, "Memory",
                       "A program's memory.\n\n"
                       "    >>> p.memory[0x401000:0x401010]            # bytes\n"
                       "    >>> p.memory[\"main\"]                       # one byte, as an int\n"
                       "    >>> p.memory.read_u32(0x404000)\n"
                       "    >>> p.memory.read_cstring(\"s_hello\")")
      .def_prop_ro(
          "blocks",
          [](const PyMemory& mem) {
            (void)mem.view->live();
            std::vector<PyBlock> out;
            for (const program::MemoryBlock& block : mem.view->program->blocks()) out.push_back({mem.view, block.id});
            return out;
          },
          "Its blocks, in address order.")
      .def(
          "create_block",
          [](const PyMemory& mem, const std::string& name, nb::handle start, std::uint64_t length, const std::optional<int>& fill, bool overlay) {
            if (fill && (*fill < 0 || *fill > 255)) throw nb::value_error("a fill is a byte: 0 to 255");
            const program::Address at = to_address(mem.view, start);
            changeset::Value::Object fields{{"name", text_field(name)}, {"address", address_field(at)}, {"length", changeset::Value::integer(static_cast<std::int64_t>(length))}};
            if (fill) fields.emplace_back("fill", changeset::Value::integer(*fill));
            if (overlay) fields.emplace_back("overlay", changeset::Value::boolean(true));
            (void)write(mem.view, "block_create", std::move(fields));
            return block_made(mem.view, at, name);
          },
          nb::arg("name"), nb::arg("start").none(), nb::arg("length"), nb::kw_only(), nb::arg("fill") = 0, nb::arg("overlay") = false,
          "Adds a memory block of ``length`` bytes at an address, and gives it: its bytes all\n"
          "``fill``, or with ``fill=None`` a block with no bytes. ``overlay`` puts it in an address\n"
          "space of its own, over addresses that may have other bytes.")
      .def(
          "create_mapped_block",
          [](const PyMemory& mem, const std::string& name, nb::handle start, std::uint64_t length, nb::handle mapped, bool bits, bool overlay) {
            const program::Address at = to_address(mem.view, start);
            changeset::Value::Object fields{{"name", text_field(name)},
                                            {"address", address_field(at)},
                                            {"length", changeset::Value::integer(static_cast<std::int64_t>(length))},
                                            {"mapped", address_field(to_address(mem.view, mapped))}};
            if (bits) fields.emplace_back("bits", changeset::Value::boolean(true));
            if (overlay) fields.emplace_back("overlay", changeset::Value::boolean(true));
            (void)write(mem.view, "block_create_mapped", std::move(fields));
            return block_made(mem.view, at, name);
          },
          nb::arg("name"), nb::arg("start").none(), nb::arg("length"), nb::arg("mapped").none(), nb::kw_only(), nb::arg("bits") = false, nb::arg("overlay") = false,
          "Adds a block whose bytes are those from another address on (a byte-mapped block), or\n"
          "with ``bits`` whose each byte is one bit of them (a bit-mapped block), and gives it.")
      .def(
          "block_at",
          [](const PyMemory& mem, nb::handle address) -> std::optional<PyBlock> {
            const program::MemoryBlock* block = mem.view->program->block_at(to_address(mem.view, address));
            return block != nullptr ? std::optional(PyBlock{mem.view, block->id}) : std::nullopt;
          },
          nb::arg("address").none(), "The block holding an address, or None.")
      .def("__contains__", [](const PyMemory& mem, nb::handle address) { return mem.view->program->block_at(to_address(mem.view, address)) != nullptr; }, nb::arg("other").none())
      .def(
          "__getitem__",
          [](const PyMemory& mem, nb::handle key) -> nb::object {
            if (PySlice_Check(key.ptr())) {
              nb::object start = key.attr("start"), stop = key.attr("stop"), step = key.attr("step");
              if (!step.is_none() && !step.equal(nb::int_(1))) throw nb::value_error("a slice of memory takes no step");
              if (start.is_none() || stop.is_none()) throw nb::value_error("a slice of memory needs both ends: memory[start:stop]");
              const program::Address first = to_address(mem.view, start), end = to_address(mem.view, stop);
              if (first.space != end.space) throw nb::value_error("the slice's ends are in different address spaces");
              if (end < first) throw nb::value_error("the slice ends before it starts");
              return as_bytes(read(mem.view, first, end.offset - first.offset));
            }
            return nb::int_(read(mem.view, to_address(mem.view, key), 1)[0]);
          },
          nb::arg("key").none(), "``memory[start:stop]`` gives the bytes from ``start`` up to ``stop``; ``memory[address]`` one byte as an int.")
      .def(
          "read", [](const PyMemory& mem, nb::handle address, std::uint64_t size) { return as_bytes(read(mem.view, to_address(mem.view, address), size)); },
          nb::arg("address").none(), nb::arg("size"), "``size`` bytes from an address. Raises :class:`NotFound` where memory isn't initialized.")
      .def("read_u8", [](const PyMemory& mem, nb::handle address) { return read_number(mem.view, address, 1); }, nb::arg("address").none(), "The byte at an address.")
      .def("read_u16", [](const PyMemory& mem, nb::handle address) { return read_number(mem.view, address, 2); }, nb::arg("address").none(), "A 16-bit number in the program's byte order.")
      .def("read_u32", [](const PyMemory& mem, nb::handle address) { return read_number(mem.view, address, 4); }, nb::arg("address").none(), "A 32-bit number in the program's byte order.")
      .def("read_u64", [](const PyMemory& mem, nb::handle address) { return read_number(mem.view, address, 8); }, nb::arg("address").none(), "A 64-bit number in the program's byte order.")
      .def(
          "write",
          [](const PyMemory& mem, nb::handle address, nb::bytes data) {
            const auto* bytes = reinterpret_cast<const std::uint8_t*>(data.c_str());
            (void)write(mem.view, "write_bytes",
                        {{"address", address_field(to_address(mem.view, address))}, {"hex", changeset::Value::bytes(changeset::Value::Bytes(bytes, bytes + data.size()))}});
          },
          nb::arg("address").none(), nb::arg("data"), "Patches bytes into initialized memory: ``p.memory.write(0x401000, b\"\\x90\\x90\")``.")
      .def(
          "checksum",
          [](const PyMemory& mem, const std::string& algorithm, nb::handle within, const std::string& source, bool xor_words, bool carry, bool ones, bool twos,
             const std::string& word_order) {
            copy::ChecksumOptions o;
            o.xor_words = xor_words;
            o.carry = carry;
            o.ones_complement = ones;
            o.twos_complement = twos;
            if (word_order == "little") o.word_order = copy::ChecksumOptions::WordOrder::Little;
            else if (word_order == "program") o.word_order = copy::ChecksumOptions::WordOrder::Program;
            else if (word_order != "big") throw nb::value_error("word_order is 'big', 'little' or 'program'");
            copy::ChecksumSource from = copy::ChecksumSource::Memory;
            if (source == "file") from = copy::ChecksumSource::OriginalFile;
            else if (source == "patched_file") from = copy::ChecksumSource::PatchedFile;
            else if (source != "memory") throw nb::value_error("source is 'memory', 'file' or 'patched_file'");
            std::optional<program::AddressSet> set;
            if (!within.is_none()) {
              set = addresses_within(mem.view, within);
              if (!set) throw nb::value_error("within is a range, a set, a block or a function");
            }
            auto got = copy::checksums(*mem.view->program, {algorithm}, o, from, set ? &*set : nullptr);
            if (!got) raise(got.error());
            return got->front().hex();
          },
          nb::arg("algorithm"), nb::arg("within").none() = nb::none(), nb::kw_only(), nb::arg("source") = "memory", nb::arg("xor") = false,
          nb::arg("carry") = false, nb::arg("ones_complement") = false, nb::arg("twos_complement") = false, nb::arg("word_order") = "big",
          "A checksum, in hex, as the Checksums panel makes it: of initialized memory (``within`` a range,\n"
          "set, block or function; all of it if none), or of the imported ``source=\"file\"`` or the\n"
          "``\"patched_file\"``. ``gy.checksum_algorithms()`` lists them; the options are Ghidra's.\n\n"
          "    >>> p.memory.checksum(\"crc32\", p.memory.blocks[\".text\"])")
      .def(
          "file_offset",
          [](const PyMemory& mem, nb::handle address) -> nb::object {
            const program::Address a = to_address(mem.view, address);
            (void)mem.view->live();
            const auto source = mem.view->program->byte_source(a);
            if (!source) return nb::none();
            return nb::make_tuple(nb::str(source->file.c_str()), source->offset);
          },
          nb::arg("address").none(),
          "The imported file and the offset in it of the byte at an address, ``(\"name\", offset)`` as\n"
          "AddressSourceInfo gives them (through a mapped block to what it maps); None where no file's byte\n"
          "is behind it.\n\n"
          "    >>> p.memory.file_offset(p.functions[\"main\"].address)\n"
          "    ('httpd', 4660)")
      .def(
          "at_file_offset",
          [](const PyMemory& mem, std::uint64_t offset, std::optional<std::string> file) {
            (void)mem.view->live();
            std::vector<PyAddress> out;
            for (const program::Address& a : mem.view->program->addresses_at_file_offset(offset, file)) out.push_back(PyAddress{mem.view, a});
            return out;
          },
          nb::arg("offset"), nb::arg("file") = nb::none(),
          "The addresses showing the byte at an offset of an imported file (``file``, its name; any if None),\n"
          "in address order: Memory.locateAddressesForFileOffset. Empty where none does.")
      .def(
          "read_cstring",
          [](const PyMemory& mem, nb::handle address, int max_length, const std::string& encoding, const std::string& errors) -> nb::object {
            if (max_length < 0) throw nb::value_error("max_length can't be negative");
            const program::Address a = to_address(mem.view, address);
            const std::vector<std::uint8_t> bytes = mem.view->live().bytes(a, max_length);
            if (bytes.empty() && max_length > 0) raise_error("NotFound", "no bytes at " + address_text(a) + ": it isn't initialized memory");
            const auto end = std::find(bytes.begin(), bytes.end(), std::uint8_t{0});
            return nb::steal(PyUnicode_Decode(reinterpret_cast<const char*>(bytes.data()), end - bytes.begin(), encoding.c_str(), errors.c_str()));
          },
          nb::arg("address").none(), nb::arg("max_length") = 4096, nb::arg("encoding") = "utf-8", nb::arg("errors") = "replace",
          "The text at an address, up to its terminating zero byte (or ``max_length`` bytes).")
      .def(
          "search",
          [](const PyMemory& mem, nb::handle pattern, nb::handle within, std::int64_t align) {
            MemorySearch search;
            search.view = mem.view;
            if (align < 1) throw nb::value_error("align is 1 or more");
            search.align = static_cast<std::uint64_t>(align);
            if (PyBytes_Check(pattern.ptr()) || PyByteArray_Check(pattern.ptr())) {
              const nb::bytes exact = nb::steal<nb::bytes>(PyBytes_FromObject(pattern.ptr()));
              const auto* data = reinterpret_cast<const std::uint8_t*>(exact.c_str());
              search.pattern.value.assign(data, data + exact.size());
              search.pattern.mask.assign(exact.size(), 0xff);
            } else if (PyUnicode_Check(pattern.ptr())) {
              auto parsed = program::BytePattern::hex(nb::cast<std::string>(pattern));
              if (!parsed) throw nb::value_error(parsed.error().message.c_str());
              search.pattern = std::move(*parsed);
            } else {
              throw nb::type_error("a pattern is bytes, or hex as text with ?? for any byte: \"48 8b ?? 24\"");
            }
            if (search.pattern.size() == 0) throw nb::value_error("there is nothing in the pattern to look for");
            const listing::ListingModel& model = mem.view->live();
            (void)model;
            if (const std::optional<program::AddressSet> inside = addresses_within(mem.view, within)) {
              search.ranges = inside->ranges();
            } else {
              for (const program::MemoryBlock& block : mem.view->program->blocks()) search.ranges.push_back({block.start, block.end()});
            }
            return search;
          },
          nb::arg("pattern"), nb::kw_only(), nb::arg("within") = nb::none(), nb::arg("align") = 1,
          "Where a pattern of bytes is in initialized memory, in address order, each match's\n"
          "first address as it is asked for. The pattern is ``bytes``, or hex as text, where\n"
          "``?`` stands for any half of a byte: ``\"48 8b ?? 24\"``, ``\"e8 ?? ?? ?? ??\"``, ``\"4?\"``.\n\n"
          "``within`` keeps it to an ``AddressSet``, an ``AddressRange``, a ``MemoryBlock``, a\n"
          "``Function``'s body or a pair of addresses ``(first, last)``; ``align`` to addresses\n"
          "that are a multiple of it.\n\n"
          "    >>> for a in p.memory.search(\"55 48 89 e5\"): print(a)\n"
          "    >>> next(p.memory.search(b\"ELF\"), None)");

  nb::class_<MemorySearch>(m, "_AddressIterator")
      .def("__iter__", [](nb::handle self) { return nb::borrow(self); })
      .def("__next__", [](MemorySearch& search) {
        const std::optional<program::Address> next = next_match(search);
        if (!next) throw nb::stop_iteration();
        return PyAddress{search.view, *next};
      });

  nb::class_<PyAnalysis>(m, "Analysis",
                         "What a run of analysis did: what :meth:`Program.analyze` gives. It is true if\n"
                         "analysis ran to its end.\n\n"
                         "    >>> done = p.analyze()\n"
                         "    >>> for task, ms in sorted(done.times.items(), key=lambda t: -t[1])[:3]:\n"
                         "    ...     print(f\"{ms:8.1f} ms  {task}\")")
      .def_prop_ro("completed", [](const PyAnalysis& a) { return a.analyzed.completed; },
                   "Whether it ran to its end. False if it was stopped, as the window's own Cancel stops it.")
      .def_prop_ro("messages", [](const PyAnalysis& a) { return a.analyzed.messages; }, "What analyzers had to say, in order.")
      .def_prop_ro(
          "times",
          [](const PyAnalysis& a) {
            nb::dict out;
            for (const auto& [task, ms] : a.analyzed.times) out[nb::str(task.c_str())] = ms;
            return out;
          },
          "How long each analyzer took, in milliseconds, by its name.")
      .def("__bool__", [](const PyAnalysis& a) { return a.analyzed.completed; })
      .def("__repr__", [](const PyAnalysis& a) {
        return "<Analysis " + std::string(a.analyzed.completed ? "completed" : "stopped") + ": " + std::to_string(a.analyzed.times.size()) + " tasks, " +
               std::to_string(a.analyzed.messages.size()) + " messages>";
      });

  auto program_class = nb::class_<PyProgram>(m, "Program",
                        "A program: what was imported from one binary, and everything said about it since.\n\n"
                        "    >>> p = proj.programs[\"/router/httpd\"]\n"
                        "    >>> p.name, p.language, p.compiler, p.image_base\n"
                        "    ('httpd', 'ARM:LE:32:v7', 'default', Address('00010000'))")
      .def_prop_ro("name", [](const PyProgram& p) { return p.view->program->name(); }, "Its name.")
      .def_prop_ro("path", [](const PyProgram& p) { return p.view->path; }, "Its path in its project: ``'/folder/name'``.")
      .def_prop_ro("language", [](const PyProgram& p) { return p.view->program->language_id(); }, "Its language's id: ``'x86:LE:64:default'``.")
      .def_prop_ro("compiler", [](const PyProgram& p) { return p.view->program->compiler_spec_id(); }, "Its compiler specification's id: ``'gcc'``.")
      .def_prop_rw(
          "image_base", [](const PyProgram& p) { return PyAddress{p.view, p.view->program->image_base()}; },
          [](PyProgram& p, nb::handle base) {
            (void)p.view->live();
            // In the window a new image base saves the program and opens it again, without its
            // undo history: that is the window's to do, with the user there to see it.
            if (p.view->inbox != nullptr) {
              raise_error("Error", "the image base of a program the application has open is set there (Set Image Base…), which saves it and opens it again");
            }
            const program::Address before = p.view->program->image_base();
            const program::Address after = to_address(p.view, base);
            if (after == before) return;
            (void)write(p.view, "image_base", {{"address", address_field(after)}});
            // RelocationFixupPlugin: what was relocated moves with the base.
            (void)write(p.view, "relocation_fixup", {{"old", address_field(before)}, {"new", address_field(after)}});
          },
          "Its image base. Setting it moves every address of the program by as much, and what was\n"
          "relocated with it: what a script holds of the program from before (addresses, the\n"
          "handles made from them) is of the old addresses. For a program a script opened; the\n"
          "application's own is rebased in its window.")
      .def(
          "set_language",
          [](PyProgram& p, std::optional<std::string> language, std::optional<std::string> compiler) {
            (void)p.view->live();
            if (p.view->inbox != nullptr) {
              raise_error("Error", "the language of a program the application has open is set there (Set Language…), which saves it and opens it again");
            }
            const program::Program& now = *p.view->program;
            if (language && *language != now.language_id()) {
              // Another language: translated, disassembled again and saved, then read again.
              p.view->change_language(*language, compiler.value_or(std::string()));
              return;
            }
            if (!compiler) raise_error("Error", "give the compiler spec: set_language(compiler=\"windows\")");
            if (*compiler == now.compiler_spec_id()) return;
            (void)write(p.view, "compiler_spec", {{"compiler", changeset::Value::text(*compiler)}});
          },
          nb::arg("language") = nb::none(), nb::arg("compiler") = nb::none(),
          "Sets its compiler spec, its language staying: ``p.set_language(compiler=\"windows\")``.\n"
          "The Decompiler's evaluation options and the specification extensions go back to their defaults,\n"
          "the data organization becomes the spec's (composites laid out again where it changed), and the\n"
          "processor's own blocks and labels are put right.\n"
          "Another language, ``p.set_language(\"ARM:LE:32:v8T\")`` (the compiler spec the language has of the\n"
          "program's, else its first), is Ghidra's Set Language done natively: the program must be saved;\n"
          "its addresses, registers and stored context are translated, its code disassembled again, and it's\n"
          "saved and read again. Addresses and handles from before are of the program as it was: get them\n"
          "again. A language Ghidra's default translator can't map to is refused. For a program a script opened.")
      .def(
          "load_libraries",
          [](PyProgram& p, std::optional<int> depth, std::optional<std::string> destination, const std::string& on_conflict) {
            (void)p.view->live();
            std::vector<std::pair<std::string, std::string>> named;
            if (depth) named.emplace_back("Recursive Library Load Depth", std::to_string(*depth));
            if (destination) named.emplace_back("Library Destination Folder", *destination);
            auto result = p.view->load_libraries(named, on_conflict);
            if (!result) raise(result.error());
            nb::dict out;
            nb::list programs, renamed, unsaved;
            for (const importer::ImportedProgram& made : result->programs) programs.append(nb::str(made.path.c_str()));
            for (const auto& [from, to] : result->renamed) renamed.append(nb::make_tuple(nb::str(from.c_str()), nb::str(to.c_str())));
            for (const auto& [path, why] : result->unsaved) unsaved.append(nb::make_tuple(nb::str(path.c_str()), nb::str(why.c_str())));
            out["programs"] = programs;
            out["renamed"] = renamed;
            out["unsaved"] = unsaved;
            out["log"] = nb::str(result->log_text.c_str());
            return out;
          },
          nb::arg("depth") = nb::none(), nb::arg("destination") = nb::none(), nb::arg("on_conflict") = "refuse",
          "Loads its libraries, as File > Load Libraries does: what it names, found in the project or\n"
          "on disk on the library search paths (import.library_search_paths) to ``depth`` (1), loaded into ``destination`` (its folder) and\n"
          "saved, then it linked to them (on ELF, its external symbols moved to their libraries) as one step.\n"
          "A library whose name the project has refuses the load, unless ``on_conflict`` is ``\"replace\"`` or\n"
          "``\"keep_both\"`` (saved beside it as name.0, name.1 …). Gives ``{\"programs\": [paths loaded],\n"
          "\"renamed\": [(asked, saved)], \"unsaved\": [(path, why)], \"log\": text}``; a save that failed leaves the\n"
          "rest saved. For a program a script opened.")
      .def(
          "decode",
          [](const PyProgram& p, nb::handle address, int count, std::optional<std::string> mode) {
            const program::Address a = to_address(p.view, address);
            listing::ListingModel& model = p.view->live();
            if (count < 1 || count > 4096) throw nb::value_error("count is 1 to 4096");
            std::optional<std::pair<std::string, std::uint64_t>> asked;
            if (mode) {
              for (const listing::ListingModel::IsaMode& m : model.isa_modes()) {
                if (m.name == *mode || m.field + "=" + std::to_string(m.value) == *mode) asked = std::pair{m.field, m.value};
              }
              if (!asked) throw nb::value_error(("the language has no instruction-set mode " + *mode + ": p.instruction_set_modes lists them").c_str());
            }
            nb::list out;
            for (const listing::ListingModel::DecodedLine& l : model.decode_preview(a, count, asked)) {
              nb::dict d;
              d["address"] = PyAddress{p.view, l.address};
              d["length"] = l.length;
              d["bytes"] = nb::str(l.bytes.c_str());
              d["text"] = nb::str(l.text.c_str());
              d["stop"] = l.stop;
              out.append(d);
            }
            return out;
          },
          nb::arg("address").none(), nb::arg("count") = 5, nb::kw_only(), nb::arg("mode") = nb::none(),
          "What the bytes from an address would be as instructions, decoded in turn and laid nowhere\n"
          "(the Data Type Preview's As code): each ``{\"address\", \"length\", \"bytes\", \"text\", \"stop\"}``;\n"
          "it ends at defined data or bytes that aren't an instruction, a last ``stop`` entry saying which.\n"
          "``mode`` is one of :attr:`instruction_set_modes`' names (``\"Thumb\"``), the program's context\n"
          "there if None.\n\n"
          "    >>> [i[\"text\"] for i in p.decode(0x8000, 3, mode=\"Thumb\")]")
      .def_prop_ro(
          "instruction_set_modes",
          [](const PyProgram& p) {
            nb::list out;
            for (const listing::ListingModel::IsaMode& m : p.view->live().isa_modes()) {
              nb::dict d;
              d["field"] = nb::str(m.field.c_str());
              d["value"] = m.value;
              d["name"] = nb::str(m.name.c_str());
              out.append(d);
            }
            return out;
          },
          "The instruction-set modes its language's context offers, each ``{\"field\", \"value\", \"name\"}``:\n"
          "ARM's TMode (ARM, Thumb), MIPS's ISA_MODE, PowerPC's vle. Empty for a language with one.")
      .def(
          "describe_address",
          [](const PyProgram& p, nb::handle address) {
            const program::Address a = to_address(p.view, address);
            const listing::ListingModel& model = p.view->live();
            nb::dict out;
            out["address"] = nb::str(address_text(a).c_str());
            nb::list sources;
            for (const listing::ListingModel::AddressFact& f : model.describe_address(a)) {
              if (f.kind == "source") {
                sources.append(nb::str(f.value.c_str()));
              } else if (f.kind == "file") {
                out["file"] = nb::make_tuple(nb::str(f.label.c_str()), std::stoull(f.value, nullptr, 16));
              } else if (f.kind == "imagebase") {
                out["imagebase"] = std::stoull(f.value, nullptr, 16);
              } else {
                out[nb::str(f.kind.c_str())] = nb::str(f.value.c_str());
              }
            }
            if (nb::len(sources) > 0) out["source"] = sources;
            return out;
          },
          nb::arg("address").none(),
          "Where an address is, as the Address field's hover says: ``{\"address\", \"imagebase\" (the\n"
          "offset from the image base, an int), \"block\" (\".text + 0x24\"), \"function\" (\"main + 0x24\"), \"data\" (its\n"
          "path: \"g_cfg.handlers[3].fn\"), \"file\" ((name, offset)), \"source\" ([\"path:line\", …])}``, each only\n"
          "where it applies.")
      .def_prop_ro(
          "pdb",
          [](const PyProgram& p) -> nb::object {
            (void)p.view->live();
            const auto identity = analysis::pdb_identity(*p.view->program);
            if (!identity) return nb::none();
            nb::dict out;
            out["file"] = nb::str(identity->file.c_str());
            out["id"] = nb::str(identity->unique_id.c_str());
            out["age"] = identity->age;
            out["loaded"] = identity->loaded;
            out["analyzed"] = identity->analyzed;
            return out;
          },
          "The PDB it names, as its loader recorded it: ``{\"file\", \"id\", \"age\", \"loaded\", \"analyzed\"}``,\n"
          "the id the GUID's 32 hex digits (else the signature's 8), ``loaded`` whether a PDB is applied\n"
          "already and ``analyzed`` whether the program is. None for a program that names none.")
      .def(
          "find_pdbs",
          [](const PyProgram& p, bool ignore_age, bool ignore_guid, bool local_only) {
            (void)p.view->live();
            nb::list out;
            for (const analysis::PdbFound& f : pdb_candidates(*p.view->program, ignore_age, ignore_guid, local_only)) out.append(pdb_found_dict(f));
            return out;
          },
          nb::kw_only(), nb::arg("ignore_age") = false, nb::arg("ignore_guid") = false, nb::arg("local_only") = false,
          "The files the Load PDB sheet's search finds for it: the symbol store, then each search location\n"
          "(analysis.pdb.symbol_storage and analysis.pdb.symbol_search), each a ``{\"file\", \"location\", \"id\",\n"
          "\"age\", \"match\", \"compressed\"}`` with ``match`` ``\"exact\"``, ``\"age differs\"`` or ``\"GUID differs\"``.\n"
          "``ignore_age`` and ``ignore_guid`` find the near ones too; ``local_only`` is Search Local.")
      .def(
          "load_pdb",
          [](PyProgram& p, std::optional<std::string> file, const std::string& control, bool source_lines, bool record, bool ignore_age, bool ignore_guid) {
            (void)p.view->live();
            analysis::PdbLoadOptions options;
            if (control == "all") {
              options.control = analysis::PdbControl::All;
            } else if (control == "types") {
              options.control = analysis::PdbControl::DataTypesOnly;
            } else if (control == "publics") {
              options.control = analysis::PdbControl::PublicSymbolsOnly;
            } else {
              throw nb::value_error("control is \"all\", \"types\" or \"publics\"");
            }
            options.source_lines = source_lines;
            options.record = record;
            std::filesystem::path pdb;
            if (file) {
              pdb = *file;
            } else {
              const auto found = pdb_candidates(*p.view->program, ignore_age, ignore_guid, false);
              const analysis::PdbFound* first = analysis::first_loadable(found, ignore_age, ignore_guid);
              if (first == nullptr) raise_error("NotFound", "no PDB found for " + p.view->path + ": p.find_pdbs() says what the search finds");
              pdb = first->file;
            }
            return PyAnalysis{p.view->analyze({}, {}, [pdb, options](analysis::Manager& manager) { return analysis::run_load_pdb(manager, pdb, options); })};
          },
          nb::arg("file") = nb::none(), nb::kw_only(), nb::arg("control") = "all", nb::arg("source_lines") = true, nb::arg("record") = false,
          nb::arg("ignore_age") = false, nb::arg("ignore_guid") = false,
          "Loads a PDB into it, as File > Load PDB File does: ``file``, else the search's first exact\n"
          "match (with ``ignore_age`` or ``ignore_guid``, its first near one), applied with Ghidra's default\n"
          "options and ``control`` (``\"all\"``, ``\"types\"`` for data types only, ``\"publics\"`` for public\n"
          "symbols only), then what it laid down analyzed: Disassemble Entry Points and Demangler Microsoft\n"
          "once each where the program has them on. ``record`` keeps the file in the PDB Universal analyzer's\n"
          "PDB File option. It gives an :class:`Analysis`; the program isn't marked analyzed. A file that\n"
          "can't be applied raises :class:`Error` with why. For the program in front in the application it\n"
          "is the application's run, as :meth:`analyze`'s is.\n\n"
          "    >>> p.pdb[\"loaded\"], [f[\"match\"] for f in p.find_pdbs()]\n"
          "    (False, ['exact'])\n"
          "    >>> p.load_pdb()")
      .def(
          "demangle",
          [](PyProgram& p, nb::handle address, std::optional<std::string> name) -> std::optional<std::string> {
            const program::Address at = to_address(p.view, address);
            std::string mangled;
            if (name) {
              mangled = *name;
            } else {
              const listing::ListingModel& model = p.view->live();
              const program::Symbol* primary = model.primary_symbol(at);
              if (primary == nullptr) raise_error("NotFound", "no symbol at " + address_text(at));
              mangled = model.symbols().name(*primary);
            }
            auto result = std::make_shared<std::optional<std::string>>();
            (void)p.view->analyze({}, {}, [at, mangled, result](analysis::Manager& manager) -> Result<void> {
              auto outcome = analysis::demangle_at(manager, at, mangled);
              if (!outcome) return std::unexpected(outcome.error());
              if (!outcome->ok) return fail(Errc::InvalidArgument, outcome->status);
              *result = outcome->result;
              return {};
            });
            return *result;
          },
          nb::arg("address"), nb::arg("name") = nb::none(),
          "Demangle Symbol (DemanglerCmd): ``name`` (the primary symbol's at ``address`` if none)\n"
          "offered to the demanglers that can read the program's names, the first that makes something of\n"
          "it applying it at ``address``: its name and namespace, and a function's signature or a variable's\n"
          "type. It gives the demangled signature, or None for a name no demangler reads; one that fails to\n"
          "demangle or apply raises :class:`Error` with why. What it changes is analyzed by the analyzers\n"
          "that are on, as one run.\n\n"
          "    >>> p.demangle(0x10000018)\n"
          "    'int psr::counter'")
      .def(
          "create_pic_switch",
          [](PyProgram& p, nb::handle address) {
            const program::Address at = to_address(p.view, address);
            (void)p.view->analyze({}, {}, [at](analysis::Manager& manager) -> Result<void> {
              std::string error;
              if (!analysis::add_pic_switch(manager, at, error)) return fail(Errc::InvalidArgument, error);
              return {};
            });
          },
          nb::arg("address"),
          "Create PIC Switch (CreatePICSwitch): the switch after the computed jump on PCL at\n"
          "``address`` (an ADDWF or MOVWF whose next code unit is still undefined), its cases found as PIC\n"
          "Switch Tables finds them, referred to from the jump and disassembled, and what that changes\n"
          "analyzed by the analyzers that are on, as one run. Raises :class:`Error` with Ghidra's message\n"
          "where it can't: not a PIC program, not such a jump, or no switch found.\n\n"
          "    >>> p.create_pic_switch(0x6a)")
      .def(
          "recover_classes",
          [](PyProgram& p, bool fixup, bool members, bool signatures, bool thiscalls, bool bookmarks, bool short_template_names, bool virtual_inheritance,
             bool library_bases, nb::handle hierarchy_of) {
            (void)p.view->live();
            analysis::ClassRecoveryOptions options;
            options.fixup = fixup;
            options.data_members = members;
            options.commit_signatures = signatures;
            options.thiscalls = thiscalls;
            options.bookmarks = bookmarks;
            options.short_template_names = short_template_names;
            options.virtual_inheritance = virtual_inheritance;
            options.library_bases = library_bases;
            if (!hierarchy_of.is_none()) {
              options.scope = analysis::ClassScope::Hierarchy;
              if (nb::isinstance<nb::int_>(hierarchy_of)) {
                options.hierarchy_of = nb::cast<std::int64_t>(hierarchy_of);
              } else {
                const std::string path = nb::cast<std::string>(hierarchy_of);
                const listing::ListingModel& model = p.view->live();
                for (const program::Symbol& s : model.symbols().all()) {
                  if (s.type == model.symbols().class_type && model.symbols().path(s) == path) options.hierarchy_of = s.id;
                }
                if (options.hierarchy_of == 0) raise_error("NotFound", "no class " + path);
              }
            }
            auto result = std::make_shared<analysis::ClassRecoveryResult>();
            (void)p.view->analyze({}, {}, [options, result](analysis::Manager& manager) -> Result<void> {
              auto recovered = analysis::recover_classes(manager, options);
              if (!recovered) return std::unexpected(recovered.error());
              *result = std::move(*recovered);
              return {};
            });
            nb::list out;
            for (const analysis::ClassInfo& c : result->classes) out.append(class_dict(p.view, c));
            return out;
          },
          nb::kw_only(), nb::arg("fixup") = true, nb::arg("members") = true, nb::arg("signatures") = true, nb::arg("thiscalls") = true,
          nb::arg("bookmarks") = true, nb::arg("short_template_names") = true, nb::arg("virtual_inheritance") = true,
          nb::arg("library_bases") = true, nb::arg("hierarchy_of") = nb::none(),
          "Recover Classes: the classes the RTTI names that aren't recovered yet, or with\n"
          "``hierarchy_of`` (a class namespace's path or id) that class's connected hierarchy, recovered as\n"
          "Ghidra's RecoverClassesFromRTTIScript does under the overwrite policy, with a record of\n"
          "each class and role kept in the program. The options are the command's;\n"
          "``virtual_inheritance`` lays out the Itanium ABI's virtual inheritance and ``library_bases`` keeps a class\n"
          "whose base is a library's, both beyond Ghidra's script. It gives the\n"
          "classes it recovered, each as :meth:`classes` gives them, and raises :class:`Error` where the\n"
          "program isn't one it reads (no RTTI, not an MSVC-ABI PE nor an Itanium ABI ELF or MinGW PE).\n"
          "Not reviewed: undo takes it back.\n\n"
          "    >>> sorted(c[\"path\"] for c in p.recover_classes())[:2]\n"
          "    ['geometry::Badge', 'geometry::Base']")
      .def(
          "classes",
          [](PyProgram& p) {
            nb::list out;
            for (const analysis::ClassInfo& c : analysis::stored_classes(p.view->live())) out.append(class_dict(p.view, c));
            return out;
          },
          "The classes Recover Classes recovered, from the records it keeps in the program: each a\n"
          "dict of ``namespace`` (its id), ``name``, ``path``, ``structure`` (a type path or None), ``descriptor``\n"
          "(its RTTI: MSVC's Class Hierarchy Descriptor, the Itanium ABI's typeinfo), ``parents``\n"
          "(``{\"namespace\", \"path\", \"virtual\"}`` each),\n"
          "``inheritance`` (``\"single\"``, ``\"multiple\"``, ``\"virtual\"`` or ``\"none\"``), ``vftables``\n"
          "(``{\"address\", \"structure\", \"slots\"}``, a slot an Address or None) and ``roles``\n"
          "(``{\"function\", \"role\", \"step\", \"reason\", \"links\", \"variant\"}``, the variant the Itanium\n"
          "ABI's mangled names give, \"C1\"…\"D2\", or None).")
      .def(
          "class_header",
          [](PyProgram& p, std::optional<std::vector<std::string>> classes, const std::string& guard, bool addresses) {
            const listing::ListingModel& model = p.view->live();
            std::vector<std::int64_t> chosen;
            for (const std::string& path : classes.value_or(std::vector<std::string>{})) {
              std::int64_t found = 0;
              for (const program::Symbol& s : model.symbols().all()) {
                if (s.type == model.symbols().class_type && model.symbols().path(s) == path) found = s.id;
              }
              if (found == 0) raise_error("NotFound", "no class " + path);
              chosen.push_back(found);
            }
            auto editor = p.view->reading_editor();
            if (!editor) raise_error("Unsupported", editor.error().message);
            analysis::ClassHeaderOptions options;
            options.guard = guard;
            options.addresses = addresses;
            auto header = analysis::class_header(**editor, model, chosen, options);
            if (!header) raise_error("NotFound", header.error().message);
            return *header;
          },
          nb::arg("classes") = nb::none(), nb::kw_only(), nb::arg("guard") = "", nb::arg("addresses") = true,
          "The recovered classes as a C++ header that compiles: ``classes`` (paths, as ns::Class; none:\n"
          "every recovered class) and their ancestors, the C types they use first, then each class with its\n"
          "bases, constructors, destructor, virtual methods in slot order and members. ``guard`` names its\n"
          "include guard; ``addresses`` puts each function's address and member's offset in comments. For the\n"
          "application's own program, its Classes panel's Export C++ Header does it.")
      .def_prop_ro("pointer_size", [](const PyProgram& p) { return p.view->program->pointer_size(); }, "The size of a pointer, in bytes.")
      .def_prop_ro("endian", [](const PyProgram& p) { return std::string(p.view->program->big_endian() ? "big" : "little"); }, "Its byte order: ``'little'`` or ``'big'``.")
      .def_prop_ro("memory", [](const PyProgram& p) { return PyMemory{p.view}; }, "Its memory: blocks and bytes.")
      .def_prop_ro("search", [](const PyProgram& p) { return PySearchApi{p.view}; },
                   "Its searches, the Search panel's modes: bytes, text, instruction sequences, similar code, scalars, possible references, address tables.")
      .def_prop_ro("functions", [](const PyProgram& p) { return PyFunctionSet{p.view}; }, "Its functions.")
      .def_prop_ro("tags", [](const PyProgram& p) { return PyFunctionTagSet{p.view}; }, "Its function tags: ``p.tags[\"CRYPTO\"].functions``.")
      .def_prop_ro("symbols", [](const PyProgram& p) { return PySymbolSet{p.view}; }, "Its symbols.")
      .def_prop_ro("instructions", [](const PyProgram& p) { return PyInstructionSet{p.view}; }, "Its instructions.")
      .def_prop_ro("data", [](const PyProgram& p) { return PyDataSet{p.view}; }, "Its defined data.")
      .def_prop_ro(
          "strings",
          [](const PyProgram& p) {
            (void)p.view->live();
            return AddressIterator<PyData>{p.view, {}, 0, {}, {}, true};
          },
          "Its defined strings, in address order: ``for s in p.strings: print(s.address, s.string)``.")
      .def_prop_ro("refs", [](const PyProgram& p) { return PyReferenceSet{p.view}; }, "Its references.")
      .def_prop_ro("comments", [](const PyProgram& p) { return PyCommentSet{p.view}; }, "Its comments.")
      .def_prop_ro("bookmarks", [](const PyProgram& p) { return PyBookmarkSet{p.view}; }, "Its bookmarks.")
      .def_prop_ro(
          "entry_points",
          [](const PyProgram& p) {
            std::vector<PyAddress> out;
            for (const program::Address& a : p.view->live().entry_points()) out.push_back({p.view, a});
            return out;
          },
          "Its entry points (what it exports), in address order.")
      .def(
          "add_entry_point", [](const PyProgram& p, nb::handle address) { (void)write(p.view, "entry_point", {{"address", address_field(to_address(p.view, address))}}); },
          nb::arg("address").none(), "Makes an address an entry point: somewhere the program can be entered from outside.")
      .def_prop_ro("namespaces", [](const PyProgram& p) { return PyNamespaceSet{p.view}; }, "Its namespaces and classes.")
      .def_prop_ro("types", [](const PyProgram& p) { return PyTypeSet{p.view}; }, "Its data types.")
      .def_prop_ro("trees", [](const PyProgram& p) { return PyTreeSet{p.view}; }, "Its program trees: its addresses divided into fragments and modules.")
      .def_prop_ro("options", [](const PyProgram& p) { return PyOptionSet{p.view}; }, "Its stored options, in lists by name.")
      .def_prop_ro("source_files", [](const PyProgram& p) { return PySourceFileSet{p.view}; }, "The source files it names, and the lines its addresses came from.")
      .def_prop_ro("registers", [](const PyProgram& p) { return PyRegisterSet{p.view}; }, "The processor's registers, and the values the program says they have where.")
      .def_prop_ro("equates", [](const PyProgram& p) { return PyEquateSet{p.view}; }, "Its equates: names shown in place of numbers.")
      .def_prop_ro("colors", [](const PyProgram& p) { return PyColorSet{p.view}; }, "The background colors of its addresses.")
      .def_prop_ro("properties", [](const PyProgram& p) { return PyPropertySet{p.view}; }, "Its property maps.")
      .def_prop_ro("externals", [](const PyProgram& p) { return PyExternalSet{p.view}; }, "What it takes from other programs: external locations, and their libraries.")
      .def_prop_ro("jni", [](const PyProgram& p) { return PyJni{p.view}; }, "Its JNI side: ``p.jni.methods()``, the native methods of a library Java loads.")
      .def(
          "decompile_many",
          [](const PyProgram& p, nb::handle functions, nb::handle options, nb::handle rules, nb::handle groups, std::optional<double> timeout) {
            return decompile_many(p.view, functions, options, rules, groups, timeout);
          },
          nb::arg("functions") = nb::none(), nb::kw_only(), nb::arg("options") = nb::none(), nb::arg("rules") = nb::none(), nb::arg("groups") = nb::none(),
          nb::arg("timeout") = nb::none(),
          "Decompiles functions (all of the program's, unless given) on every decompiler process,\n"
          "and gives each :class:`Decompiled` as it finishes, in whatever order that is. Each is\n"
          "decompiled as its own settings have the decompiler; ``options``, ``rules``, ``groups``\n"
          "and ``timeout`` are as ``Function.decompile()`` takes them, for every one.\n\n"
          "    >>> for d in p.decompile_many():\n"
          "    ...     if d.ok and \"strcpy\" in d.c: print(d.function.name)")
      .def(
          "call_graph",
          [](const PyProgram& p, bool thunks, bool externals, bool computed, bool tail_jumps, bool address_taken, bool isolated) {
            return program_call_graph(p.view, thunks, externals, computed, tail_jumps, address_taken, isolated);
          },
          nb::kw_only(), nb::arg("fold_thunks") = true, nb::arg("externals") = true, nb::arg("computed") = true, nb::arg("tail_jumps") = false,
          nb::arg("address_taken") = false, nb::arg("isolated") = true,
          nb::sig("def call_graph(self, *, fold_thunks: bool = True, externals: bool = True, computed: bool = True, tail_jumps: bool = False, "
                  "address_taken: bool = False, isolated: bool = True) -> object"),
          "Every call in the program, a :class:`gy.graph.Graph` (``type`` ``\"Call Graph\"``): a\n"
          "vertex for each function by its entry address, with ``VertexType`` (``Body`` or\n"
          "``External``), ``Address``, and ``Library``, ``Thunk`` and ``Exported`` where so; an\n"
          "edge for each caller and callee, with ``Count``, the calls it makes. What counts as a\n"
          "call is as ``Function.call_graph()`` takes it; folding thunks, a thunk has no edges.\n"
          "``isolated`` keeps the functions that call nothing and that nothing calls.\n\n"
          "    >>> g = p.call_graph()\n"
          "    >>> g.shortest_path(g.vertex(str(p.functions[\"main\"].address)), g.vertex(str(p.functions[\"memcpy\"].address)))")
      .def(
          "graph",
          [](const PyProgram& p, const std::string& kind, const std::optional<std::string>& model, nb::handle selection, nb::handle location, int max_code_lines,
             bool entry_point_nexus, int max_reference_depth) {
            return program_graph(p.view, kind, model, selection, location, max_code_lines, entry_point_nexus, max_reference_depth);
          },
          nb::arg("kind"), nb::kw_only(), nb::arg("model") = nb::none(), nb::arg("selection") = nb::none(), nb::arg("location") = nb::none(), nb::arg("max_code_lines") = 10,
          nb::arg("entry_point_nexus") = false, nb::arg("max_reference_depth") = 1,
          nb::sig("def graph(self, kind: str, *, model: str | None = None, "
                  "selection: AddressSet | AddressRange | MemoryBlock | Function | tuple[AddressLike, AddressLike] | None = None, location: AddressLike | None = None, "
                  "max_code_lines: int = 10, entry_point_nexus: bool = False, max_reference_depth: int = 1) -> object"),
          "A graph of Ghidra's Graph menu, a :class:`gy.graph.Graph` with the vertices, edges and\n"
          "attributes Ghidra's has: ``\"block_flow\"``, ``\"code_flow\"``, ``\"calls\"``,\n"
          "``\"data_references\"``, ``\"data_references_to\"`` or ``\"data_references_from\"``. As\n"
          "the menu has it, a graph is of the ``selection`` (an :class:`AddressSet`, a range, a\n"
          "function …) if one is given, else of the function holding ``location``, else of the\n"
          "whole program; a data references graph starts from ``location``. ``model`` is the\n"
          "block model's name (``\"Simple Block\"`` for a flow graph, ``\"Isolated Entry\"`` for\n"
          "calls). ``max_code_lines``, ``entry_point_nexus`` and ``max_reference_depth`` are\n"
          "Ghidra's Program Graph options. Shown, it is styled and labeled as the menu's is.\n\n"
          "    >>> gy.graph.show(p.graph(\"code_flow\", location=fn))")
      .def(
          "address", [](const PyProgram& p, nb::handle value) { return PyAddress{p.view, to_address(p.view, value)}; }, nb::arg("value").none(),
          "An address of the program from anything address-like: a number, ``\"0x401000\"``,\n"
          "``\"ram:00401000\"``, a symbol's name, ``\"main+0x20\"``, or something with an address.\n\n"
          "    >>> p.address(\"main+4\")\n"
          "    Address('00401004')")
      .def(
          "disassemble",
          [](const PyProgram& p, nb::handle address) { (void)write(p.view, "disassemble", {{"address", address_field(to_address(p.view, address))}}); },
          nb::arg("address").none(), "Disassembles from an address, following where the code flows.")
      .def(
          "clear",
          [](const PyProgram& p, nb::handle first, nb::handle last, nb::kwargs options) {
            const program::Address a = to_address(p.view, first);
            const program::Address b = last.is_none() ? a : to_address(p.view, last);
            if (options.size() == 0) {
              (void)write(p.view, "clear", {{"address", address_field(a)}, {"end", address_field(b)}});
              return;
            }
            // Ghidra's Clear with Options: only what is chosen goes.
            constexpr const char* kOptions[] = {"instructions", "data", "symbols", "comments", "properties", "functions", "registers", "equates",
                                                "user_references", "analysis_references", "import_references", "default_references", "bookmarks"};
            changeset::Value::Object chosen;
            for (auto [key, value] : options) {
              const std::string name = nb::cast<std::string>(key);
              if (std::ranges::none_of(kOptions, [&](const char* known) { return name == known; })) {
                std::string all;
                for (const char* known : kOptions) all += (all.empty() ? "" : ", ") + std::string(known);
                throw nb::type_error(("clear() has no option \"" + name + "\": " + all).c_str());
              }
              chosen.emplace_back(name, changeset::Value::boolean(nb::cast<bool>(value)));
            }
            (void)write(p.view, "clear_options", {{"address", address_field(a)}, {"end", address_field(b)}, {"options", changeset::Value::object(std::move(chosen))}});
          },
          nb::arg("first").none(), nb::arg("last") = nb::none(), nb::arg("options"),
          "Clears the code units from ``first`` to ``last`` (or the one at ``first``): the\n"
          "instructions and data defined there, back to undefined bytes.\n\n"
          "With options it clears as Clear with Options does, only what is chosen:\n"
          "``p.clear(a, b, comments=True, bookmarks=True)``. The options are ``instructions``,\n"
          "``data``, ``symbols``, ``comments``, ``properties``, ``functions``, ``registers``,\n"
          "``equates``, ``user_references``, ``analysis_references``, ``import_references``,\n"
          "``default_references`` and ``bookmarks``.")
      .def_prop_ro(
          "read_only", [](const PyProgram& p) { return p.view->why_read_only().has_value(); }, "Whether it can only be read.")
      .def_prop_ro("read_only_reason", [](const PyProgram& p) { return p.view->why_read_only(); }, "Why it can only be read, or None.")
      .def_prop_ro("modified", [](const PyProgram& p) { return p.view->modified(); }, "Whether it has changes that aren't saved.")
      .def(
          "analyze",
          [](const PyProgram& p, const std::optional<std::vector<std::string>>& only, const std::optional<std::vector<std::string>>& disable) {
            return PyAnalysis{p.view->analyze(only.value_or(std::vector<std::string>()), disable.value_or(std::vector<std::string>()))};
          },
          nb::kw_only(), nb::arg("only") = nb::none(), nb::arg("disable") = nb::none(),
          "Runs auto-analysis over the program and waits for it: the analyzers the program's own\n"
          "options have on, set up from the settings as ``geryon-cli analyze`` and the window's\n"
          "Analyze are. ``only`` names the analyzers to run and no others; ``disable`` names\n"
          "those to leave out. It gives an :class:`Analysis`.\n\n"
          "What analysis changes is steps of undo, and isn't saved until ``p.save()``. Ctrl+C\n"
          "stops it, and what it did until then stays.\n\n"
          "For the program in front in the application it is the application's analysis that\n"
          "runs, with its progress and its Cancel in the window, and the script that waits; a\n"
          "script interrupted while it waits leaves the analysis going. :class:`Conflict` if\n"
          "the application is analyzing the program already.\n\n"
          "    >>> p.analyze(disable=[\"Decompiler Parameter ID\"])")
      .def_prop_ro(
          "analyzing", [](const PyProgram& p) { return p.view->analyzing(); },
          "Whether the application is analyzing it. A write then waits for analysis to get between\n"
          "two of its steps and goes ahead of it there; a transaction waits once, for all of its\n"
          "writes. Until analysis ends there is nothing to undo or redo, as in the window, and\n"
          "``save()`` raises :class:`Conflict`.")
      .def(
          "transaction", [](const PyProgram& p, std::optional<std::string> name) { return make_transaction(p.view, std::move(name)); },
          nb::arg("name") = nb::none(),
          "A block whose writes are one step of undo, called ``name``, and all or nothing: an\n"
          "exception leaving it takes back what it wrote.\n\n"
          "    >>> with p.transaction(\"Apply vtable names\"):\n"
          "    ...     for slot, name in names.items(): p.symbols.create(slot, name)")
      .def(
          "dry_run", [](const PyProgram& p, std::optional<std::string> label) { return make_dry_run(p.view, std::move(label)); },
          nb::arg("label") = nb::none(),
          "A block whose writes are tried and taken back, leaving a :class:`ChangeSet` of them:\n"
          "inside it the script sees what it wrote; after it the program is as it was.\n\n"
          "    >>> with p.dry_run() as cs:\n"
          "    ...     fn.name = \"parse_header\"\n"
          "    >>> print(cs); cs.apply()")
      .def("save", [](const PyProgram& p) { p.view->save(); }, "Saves it, as its next version in the project. Changes not saved are lost when it closes.")
      .def("undo", [](const PyProgram& p) { return p.view->undo(); }, "Undoes the last step; False where there is none. A run's writes are one step.")
      .def("redo", [](const PyProgram& p) { return p.view->redo(); }, "Redoes the step last undone; False where there is none.")
      .def_prop_ro("can_undo", [](const PyProgram& p) { return p.view->can_undo(); }, "Whether there is a step to undo.")
      .def_prop_ro("can_redo", [](const PyProgram& p) { return p.view->can_redo(); }, "Whether there is a step to redo.")
      .def_prop_ro("closed", [](const PyProgram& p) { return p.view->closed(); }, "Whether it has been closed.")
      .def("close", [](PyProgram& p) { p.view->close(); }, "Closes the program. What was got from it can't be used afterwards.")
      .def("__enter__", [](nb::handle self) { return nb::borrow(self); })
      .def("__exit__",
           [](PyProgram& p, nb::handle, nb::handle, nb::handle) {
             p.view->close();
             return false;
           },
           nb::arg("type").none(), nb::arg("value").none(), nb::arg("traceback").none())
      .def("__eq__",
           [](const PyProgram& p, nb::handle other) -> nb::object {
             if (!nb::isinstance<PyProgram>(other)) return nb::borrow(Py_NotImplemented);
             return nb::bool_(p.view == nb::cast<const PyProgram&>(other).view);
           }, nb::arg("other").none())
      .def("__hash__", [](const PyProgram& p) -> Py_hash_t { return PyObject_Hash(nb::int_(reinterpret_cast<std::uintptr_t>(p.view.get())).ptr()); })
      .def("__repr__", [](const PyProgram& p) { return "<Program " + p.view->path + (p.view->closed() ? " (closed)>" : ">"); });
  bind_program_patches(program_class);
  bind_program_diff(m, program_class);
}

}  // namespace geryon::script::detail
