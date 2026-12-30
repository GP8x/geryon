#include "geryon/listing/patches.hh"

#include <algorithm>

#include "geryon/listing/model.hh"
#include "geryon/program/address_set.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/pending_bytes.hh"
#include "geryon/program/program.hh"

namespace geryon::listing {

namespace {

using program::Address;
using program::AddressSet;

constexpr int kApplied = 5, kAppliedOther = 6;  // Relocation.Status
constexpr std::size_t kChunk = 64 * 1024;

/// Where an address's byte comes from in file bytes: which, and at what offset in them.
struct FileSpot {
  const program::FileBytes* file = nullptr;
  std::uint64_t offset = 0;
};

std::optional<FileSpot> file_spot(const program::Program& p, Address a) {
  const program::MemoryBlock* block = p.block_at(a);
  if (block == nullptr) return std::nullopt;
  const std::uint64_t in_block = a.offset - block->start.offset;
  for (const program::SubBlock& s : block->subs) {
    if (s.type != program::SubBlock::FileBytes || in_block < s.offset || in_block >= s.offset + s.length) continue;
    const auto fb = std::ranges::find(p.file_bytes(), static_cast<std::int64_t>(s.int_data), &program::FileBytes::id);
    if (fb == p.file_bytes().end()) return std::nullopt;
    return FileSpot{&*fb, static_cast<std::uint64_t>(s.long_data) + (in_block - s.offset)};
  }
  return std::nullopt;
}

}  // namespace

Result<Patches> find_patches(const ListingModel& model, const PatchQuery& query) {
  const program::Program& p = model.program();
  Patches out;

  // The records, and what they cover.
  struct Recorded {
    Address at;
    const program::ProvenanceRecord* record;
  };
  std::vector<Recorded> recorded;
  AddressSet covered;
  for (const auto& [a, row] : model.provenance_records().all()) {
    const auto it = row.find(program::kAboutPatch);
    if (it == row.end() || it->second.length <= 0) continue;
    const Address last{a.space, a.offset + static_cast<std::uint64_t>(it->second.length) - 1};
    if (last.offset < a.offset) continue;
    recorded.push_back({a, &it->second});
    covered.add(a, last);
  }

  // What differs from the file, where the current layer has bytes of its own.
  AddressSet differing;
  if (query.unrecorded) {
    AddressSet relocated;
    if (auto relocations = p.relocations()) {
      for (const program::Relocation& r : *relocations) {
        if ((r.status != kApplied && r.status != kAppliedOther) || !r.bytes || r.bytes->empty()) continue;
        const program::MemoryBlock* block = p.block_at(r.address);
        if (block == nullptr) continue;
        const std::uint64_t room = block->end().offset - r.address.offset + 1;
        relocated.add(r.address, Address{r.address.space, r.address.offset + std::min<std::uint64_t>(r.bytes->size(), room) - 1});
      }
    }
    std::vector<std::byte> was(kChunk), now(kChunk);
    for (const program::FileBytes& fb : p.file_bytes()) {
      // The runs of file offsets whose bytes differ.
      std::vector<std::pair<std::uint64_t, std::uint64_t>> runs;  // [first, end)
      std::uint64_t base = 0;
      for (const db::ChainedBuffer& buffer : fb.modified) {
        for (const auto& [first, end] : buffer.own_ranges()) {
          for (std::uint64_t at = base + first; at < base + end; at += kChunk) {
            const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(kChunk, base + end - at));
            if (!p.read_file_bytes(fb, at, std::span(was).first(n), false) || !p.read_file_bytes(fb, at, std::span(now).first(n), true)) continue;
            for (std::size_t i = 0; i < n; ++i) {
              if (was[i] == now[i]) continue;
              const std::uint64_t o = at + i;
              if (!runs.empty() && runs.back().second == o) {
                ++runs.back().second;
              } else {
                runs.emplace_back(o, o + 1);
              }
            }
          }
        }
        base += buffer.size();
      }
      if (runs.empty()) continue;
      // Each to the addresses its file bytes show at.
      for (const program::MemoryBlock& block : p.blocks()) {
        for (const program::SubBlock& s : block.subs) {
          if (s.type != program::SubBlock::FileBytes || s.int_data != fb.id) continue;
          const auto from = static_cast<std::uint64_t>(s.long_data), to = from + s.length;  // [from, to)
          for (const auto& [first, end] : runs) {
            const std::uint64_t lo = std::max(first, from), hi = std::min(end, to);
            if (lo >= hi) continue;
            const Address a{block.start.space, block.start.offset + s.offset + (lo - from)};
            differing.add(a, Address{a.space, a.offset + (hi - lo) - 1});
          }
        }
      }
    }
    differing.remove(relocated);
    differing.remove(covered);
  }

  const auto read_now = [&](Address a, std::uint64_t length) {
    std::vector<std::byte> bytes(static_cast<std::size_t>(length));
    if (!p.read(a, bytes)) bytes.clear();
    return bytes;
  };
  const auto place = [&](PatchRow& row) {
    if (const auto spot = file_spot(p, row.address)) {
      row.file_offset = static_cast<std::uint64_t>(spot->file->file_offset) + spot->offset;
      row.file = spot->file->name;
    }
  };
  if (query.recorded) {
    for (const Recorded& r : recorded) {
      PatchRow row;
      row.address = r.at;
      row.length = static_cast<std::uint64_t>(r.record->length);
      row.original = program::bytes_of_hex(r.record->previous).value_or(std::vector<std::byte>{});
      row.current = read_now(r.at, row.length);
      row.record = *r.record;
      row.changed_since = program::content_hash(program::hex_bytes(row.current)) != r.record->hash;
      place(row);
      out.rows.push_back(std::move(row));
    }
  }
  for (const AddressSet::Range& range : differing.ranges()) {
    PatchRow row;
    row.address = range.first;
    row.length = range.last.offset - range.first.offset + 1;
    row.current = read_now(range.first, row.length);
    place(row);
    if (const auto spot = file_spot(p, range.first)) {
      row.original.resize(static_cast<std::size_t>(row.length));
      if (!p.read_file_bytes(*spot->file, spot->offset, row.original, false)) row.original.clear();
    }
    out.rows.push_back(std::move(row));
  }
  std::ranges::sort(out.rows, {}, &PatchRow::address);
  if (out.rows.size() > query.max) {
    out.rows.resize(query.max);
    out.more = true;
  }
  return out;
}

std::string code_text(ListingModel& model, Address at, std::span<const std::byte> bytes, int most) {
  const auto unit = model.defined_unit(at);
  if (!unit || !unit->instruction || bytes.empty()) return {};
  program::InstructionReader& reader = model.instruction_reader();
  program::PendingBytes overlay;
  overlay.write(at, bytes);
  reader.set_pending(&overlay);
  struct Unset {
    program::InstructionReader& r;
    ~Unset() { r.set_pending(nullptr); }
  } unset{reader};
  std::string out;
  Address pos = unit->first;
  const std::uint64_t end = at.offset + bytes.size();  // one past
  for (int n = 0; n < most && pos.offset < end; ++n) {
    auto parsed = reader.parse(pos, reader.context_at(pos), false);
    if (!parsed || parsed->instruction.length <= 0) {
      out += out.empty() ? "??" : "; ??";
      break;
    }
    if (!out.empty()) out += "; ";
    out += parsed->instruction.text();
    pos = Address{pos.space, pos.offset + static_cast<std::uint64_t>(parsed->instruction.length)};
  }
  if (pos.offset < end) out += " …";
  return out;
}

}  // namespace geryon::listing
