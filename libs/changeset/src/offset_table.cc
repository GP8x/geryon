#include "geryon/changeset/offset_table.hh"

#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::changeset {

namespace {

using program::Address;

Item item(std::string op, Value::Object fields) {
  Item i;
  i.op = std::move(op);
  i.fields = std::move(fields);
  return i;
}

const char* type_of(int size) {
  switch (size) {
    case 1: return "byte";
    case 2: return "word";
    case 8: return "qword";
    default: return "dword";
  }
}

}  // namespace

Result<std::vector<OffsetEntry>> offset_entries(const listing::ListingModel& model, const OffsetTableQuery& q) {
  if (q.size != 1 && q.size != 2 && q.size != 4 && q.size != 8) return fail(Errc::InvalidArgument, "An entry is 1, 2, 4 or 8 bytes");
  if (q.within.empty()) return fail(Errc::InvalidArgument, "Select the table");
  if (q.scale == 0) return fail(Errc::InvalidArgument, "The scale can't be 0");
  const program::Program& p = model.program();
  std::vector<OffsetEntry> out;
  const bool big = p.big_endian();
  for (const program::AddressSet::Range& r : q.within.ranges()) {
    for (std::uint64_t at = r.first.offset; at + static_cast<std::uint64_t>(q.size) - 1 <= r.last.offset && at >= r.first.offset;
         at += static_cast<std::uint64_t>(q.size)) {
      const Address a{r.first.space, at};
      if (model.is_instruction(a)) return fail(Errc::InvalidArgument, "The table can't hold instructions: " + program::ghidra_address_string(a));
      std::vector<std::byte> bytes(static_cast<std::size_t>(q.size));
      if (auto read = p.read(a, bytes); !read) return std::unexpected(read.error());
      std::uint64_t raw = 0;
      for (int i = 0; i < q.size; ++i) {
        const auto b = static_cast<std::uint64_t>(bytes[static_cast<std::size_t>(big ? i : q.size - 1 - i)]);
        raw = (raw << 8) | b;
      }
      std::int64_t value = static_cast<std::int64_t>(raw);
      if (q.is_signed && q.size < 8 && ((raw >> (8 * q.size - 1)) & 1) != 0) value = static_cast<std::int64_t>(raw | (~std::uint64_t{0} << (8 * q.size)));
      OffsetEntry e;
      e.at = a;
      e.value = value;
      const Address base = q.base_kind == OffsetTableQuery::Base::Entry ? a : q.base_kind == OffsetTableQuery::Base::ImageBase ? p.image_base() : q.base;
      if (base.valid()) {
        // Base.add, which refuses to wrap (AddressOutOfBoundsException).
        std::int64_t delta = 0;
        std::uint64_t to = 0;
        bool ok = !__builtin_mul_overflow(value, q.scale, &delta);
        if (ok && delta >= 0) {
          ok = !__builtin_add_overflow(base.offset, static_cast<std::uint64_t>(delta), &to);
        } else if (ok) {
          const std::uint64_t back = static_cast<std::uint64_t>(-(delta + 1)) + 1;
          ok = base.offset >= back;
          to = base.offset - back;
        }
        if (ok && (base.space == nullptr || to <= base.space->max_offset())) {
          e.target = Address{base.space, to};
          e.in_memory = p.block_at(*e.target) != nullptr;
        }
      }
      out.push_back(e);
      if (at + static_cast<std::uint64_t>(q.size) < at) break;
    }
  }
  if (out.empty()) return fail(Errc::InvalidArgument, "The selection holds no whole entry");
  return out;
}

Result<ChangeSet> offset_table_changeset(const listing::ListingModel& model, const OffsetTableQuery& q, std::string label) {
  auto entries = offset_entries(model, q);
  if (!entries) return std::unexpected(entries.error());
  ChangeSet cs;
  cs.label = std::move(label);
  for (const program::AddressSet::Range& r : q.within.ranges()) {
    cs.items.push_back(item("clear", {{"address", Value::text(r.first.str())}, {"end", Value::text(r.last.str())}}));
  }
  for (const OffsetEntry& e : *entries) {
    cs.items.push_back(item("create_data", {{"address", Value::text(e.at.str())}, {"type", Value::text(type_of(q.size))}}));
    if (!e.target) continue;  // nothing to point to: the item alone
    cs.items.push_back(item("ref_memory", {{"from", Value::text(e.at.str())}, {"to", Value::text(e.target->str())}, {"op_index", Value::integer(0)},
                                           {"type", Value::text("DATA")}, {"source", Value::text("user")}}));
    cs.items.push_back(item("ref_primary", {{"from", Value::text(e.at.str())}, {"to", Value::text(e.target->str())}, {"op_index", Value::integer(0)},
                                            {"primary", Value::boolean(true)}}));
  }
  if (q.disassemble_targets) {
    for (const OffsetEntry& e : *entries) {
      if (e.target && e.in_memory && !model.is_instruction(*e.target)) cs.items.push_back(item("disassemble", {{"address", Value::text(e.target->str())}}));
    }
  }
  return cs;
}

}  // namespace geryon::changeset
