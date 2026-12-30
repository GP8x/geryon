// One patch, one step: the bytes written, the code under them taken off and read
// again with the step's own bytes, and a record of it in the Geryon Provenance map.

#include <algorithm>
#include <chrono>
#include <ctime>
#include <map>

#include "geryon/edit/editor.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/provenance_records.hh"
#include "geryon/program/symbols.hh"

namespace geryon::edit {

using program::Address;
using program::AddressSet;

namespace {

/// How far the code read again may run on past a patch before it meets an instruction boundary.
constexpr int kHealLimit = 256;

std::string utc_now() {
  const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
  std::tm t{};
  gmtime_r(&now, &t);
  char out[32];
  std::strftime(out, sizeof out, "%Y-%m-%dT%H:%M:%SZ", &t);
  return out;
}

Address plus(Address a, std::uint64_t n) { return Address{a.space, a.offset + n}; }

/// The instructions a range overlaps, by their first address.
void instructions_over(const listing::ListingModel& model, Address first, Address last, std::map<Address, Address>& into, bool* data = nullptr) {
  const auto take = [&](const listing::ListingModel::DefinedUnit& u) {
    if (u.instruction) {
      into.emplace(u.first, u.last);
    } else if (data != nullptr) {
      *data = true;
    }
  };
  if (const auto holding = model.defined_unit(first)) take(*holding);
  for (const auto& u : model.defined_units(first, last)) take(u);
}

}  // namespace

std::string patch_step_name(listing::ListingModel& model, Address at, std::span<const std::byte> bytes) {
  std::string name = "Patch " + program::ghidra_address_string(at);
  const auto unit = model.defined_unit(at);
  if (!unit || !unit->instruction || bytes.empty()) return name;
  program::InstructionReader& reader = model.instruction_reader();
  const program::InstructionReader::Stored* stored = reader.find(unit->first);
  if (stored == nullptr) return name;
  auto was = reader.get(*stored);
  if (!was) return name;
  program::PendingBytes trial;
  trial.write(at, bytes);
  reader.set_pending(&trial);
  auto becomes = reader.parse(unit->first, reader.context_at(unit->first), was->in_delay_slot);
  reader.set_pending(nullptr);
  if (!becomes || becomes->instruction.mnemonic == was->mnemonic) return name;
  return name + ": " + was->mnemonic + " → " + becomes->instruction.mnemonic;
}

Result<PatchResult> Editor::edit_value(Address at, int length, std::int64_t type, bool in_composite, std::span<const std::byte> bytes,
                                       listing::ListingModel& model, PatchOptions options) {
  if (bytes.empty()) return fail(Errc::InvalidArgument, "there are no bytes to write");
  const bool resize = bytes.size() != static_cast<std::size_t>(std::max(length, 0));
  if (resize && in_composite) {
    return fail(Errc::InvalidArgument, "A value inside a structure, union or array keeps its length: this one takes " + std::to_string(bytes.size()) +
                                           " bytes, not " + std::to_string(length));
  }
  const Address end = plus(at, bytes.size() - 1);
  if (end.offset < at.offset) return fail(Errc::InvalidArgument, "the bytes run past the end of the address space");
  // PatchDataAction.applyPatch: clearCodeUnits(at, end, false), setBytes, createData(at, base type,
  // the new length).
  const std::size_t cleared_before = cleared_.size();
  if (resize) {
    if (auto r = clear_code_units(at, end, false, model); !r) return std::unexpected(r.error());
  }
  options.code = PatchOptions::Code::Refuse;
  auto done = patch(at, bytes, model, options);
  if (!done) return std::unexpected(done.error());
  for (std::size_t i = cleared_before; i < cleared_.size(); ++i) done->cleared.add(cleared_[i].first, cleared_[i].second);
  if (resize) {
    if (auto r = create_data(at, TypeSpec::stored(types().typedef_base(type)), model, false, static_cast<int>(bytes.size())); !r) return std::unexpected(r.error());
    done->changed = true;
  }
  return done;
}

Result<PatchResult> Editor::patch(Address at, std::span<const std::byte> bytes, listing::ListingModel& model, const PatchOptions& options) {
  PatchResult out;
  if (bytes.empty()) return out;
  const Address end = plus(at, bytes.size() - 1);
  if (end.offset < at.offset) return fail(Errc::InvalidArgument, "the bytes run past the end of the address space");
  std::vector<std::byte> previous(bytes.size());
  if (auto r = bytes_now(at, previous); !r) return std::unexpected(r.error());
  const bool same = std::ranges::equal(previous, bytes);
  // patchProgram clears and disassembles whatever the bytes were; the rest do nothing for the
  // bytes already there.
  if (same && options.code != PatchOptions::Code::Assembler) return out;
  out.changed = !same;

  switch (options.code) {
    case PatchOptions::Code::Refuse:
      if (auto r = write_bytes(at, bytes, model); !r) return std::unexpected(r.error());
      break;
    case PatchOptions::Code::Assembler: {
      // listing.clearCodeUnits(at, end, false); memory.setBytes; dis.disassemble(at, [at, end]).
      std::map<Address, Address> units;
      if (const auto holding = model.defined_unit(at)) units.emplace(holding->first, holding->last);
      for (const auto& u : model.defined_units(at, end)) units.emplace(u.first, u.last);
      for (const auto& [first, last] : units) out.cleared.add(first, last);
      if (auto r = clear_code_units(at, end, false, model); !r) return std::unexpected(r.error());
      if (auto r = write_bytes(at, bytes, model, true); !r) return std::unexpected(r.error());
      AddressSet restricted;
      restricted.add(at, end);
      auto made = disassemble(at, model, &restricted, true);
      if (!made) return std::unexpected(made.error());
      out.disassembled = std::move(*made);
      if (same) return out;  // nothing to record
      break;
    }
    case PatchOptions::Code::Redisassemble: {
      std::map<Address, Address> clear;
      instructions_over(model, at, end, clear);
      AddressSet restricted;
      if (!clear.empty()) {
        // Read the code on from the first instruction it touches, with the new bytes, until it
        // meets an instruction boundary past the patch: what it runs into is cleared too.
        program::PendingBytes trial = written_;
        trial.write(at, bytes);
        program::InstructionReader& reader = model.instruction_reader();
        reader.set_pending(&trial);
        struct Unset {
          program::InstructionReader& r;
          ~Unset() { r.set_pending(nullptr); }
        } unset{reader};
        Address pos = clear.begin()->first;
        Address span_last = std::max(end, clear.rbegin()->second);
        int slot_bytes = 0;  // still to come in a delay slot
        for (int n = 0; n < kHealLimit && pos <= span_last; ++n) {
          auto parsed = reader.parse(pos, reader.context_at(pos), slot_bytes > 0);
          if (!parsed || parsed->instruction.length <= 0) break;
          const program::Instruction& in = parsed->instruction;
          const Address last = plus(pos, static_cast<std::uint64_t>(in.length) - 1);
          if (last.offset < pos.offset) break;
          bool data = false;
          std::map<Address, Address> more;
          instructions_over(model, pos, last, more, &data);
          if (data) break;  // the code runs into data, which stays
          restricted.add(pos, last);
          for (const auto& [first, l] : more) {
            clear.emplace(first, l);
            if (span_last < l) span_last = l;
          }
          slot_bytes = slot_bytes > 0 ? slot_bytes - in.length : in.delay_slot_bytes;
          if (slot_bytes <= 0 && !program::flow_type_info(in.proto_flow).fall && last >= end) break;
          pos = plus(last, 1);
          if (pos.offset == 0) break;
        }
      }
      // The instructions in runs, each run cleared at once.
      std::vector<std::pair<Address, Address>> runs;
      for (const auto& [first, last] : clear) {
        if (!runs.empty() && runs.back().second.offset + 1 == first.offset && runs.back().second.space == first.space) {
          runs.back().second = last;
        } else {
          runs.emplace_back(first, last);
        }
      }
      const std::size_t cleared_before = cleared_.size();
      for (const auto& [first, last] : runs) {
        if (auto r = clear_code_units(first, last, false, model); !r) return std::unexpected(r.error());
      }
      for (std::size_t i = cleared_before; i < cleared_.size(); ++i) out.cleared.add(cleared_[i].first, cleared_[i].second);
      if (auto r = write_bytes(at, bytes, model, true); !r) return std::unexpected(r.error());
      if (!clear.empty()) {
        restricted.add(out.cleared);
        restricted.add(at, end);
        // From the first thing cleared: a delay slot's instruction goes with the one it's in.
        auto made = disassemble(std::min(clear.begin()->first, out.cleared.empty() ? clear.begin()->first : out.cleared.first()), model, &restricted, true);
        if (!made) return std::unexpected(made.error());
        out.disassembled = std::move(*made);
      }
      break;
    }
  }
  if (!options.record) return out;

  // The record, with those it overlaps merged into one at the first start.
  struct Old {
    Address at;
    program::ProvenanceRecord record;
  };
  std::vector<Old> olds;
  for (const auto& [a, row] : model.provenance_records().all()) {
    if (a.space != at.space || end < a) continue;
    const auto it = row.find(program::kAboutPatch);
    if (it == row.end() || it->second.length <= 0) continue;
    if (plus(a, static_cast<std::uint64_t>(it->second.length) - 1) < at) continue;
    // As this step has it.
    auto now = property(a, program::kProvenanceMap);
    if (!now) return std::unexpected(now.error());
    if (!*now || (*now)->kind != program::PropertyValue::String) continue;
    const auto records = program::ProvenanceRecords::parse_row((*now)->text);
    if (!records) continue;
    const auto mine = records->find(program::kAboutPatch);
    if (mine == records->end() || mine->second.length <= 0) continue;
    olds.push_back({a, mine->second});
  }
  Address first = at, last = end;
  for (const Old& o : olds) {
    first = std::min(first, o.at);
    last = std::max(last, plus(o.at, static_cast<std::uint64_t>(o.record.length) - 1));
  }
  const auto length = static_cast<std::size_t>(last.offset - first.offset + 1);
  std::vector<std::byte> now(length), before(length);
  if (auto r = bytes_now(first, now); !r) return std::unexpected(r.error());
  before = now;
  std::ranges::copy(previous, before.begin() + static_cast<std::ptrdiff_t>(at.offset - first.offset));
  std::string notes;
  const auto add_note = [&](const std::string& note) {
    if (note.empty() || notes == note || notes.ends_with("; " + note) || notes.find(note + "; ") != std::string::npos) return;
    notes += notes.empty() ? note : "; " + note;
  };
  for (const Old& o : olds) {
    // What was there before the older patch, which this one's previous bytes may be.
    if (const auto was = program::bytes_of_hex(o.record.previous); was && was->size() == static_cast<std::size_t>(o.record.length)) {
      std::ranges::copy(*was, before.begin() + static_cast<std::ptrdiff_t>(o.at.offset - first.offset));
    }
    add_note(o.record.note);
  }
  add_note(options.note);

  const auto write_row = [&](Address a, const std::optional<program::ProvenanceRecord>& record) -> Result<void> {
    auto row_now = property(a, program::kProvenanceMap);
    if (!row_now) return std::unexpected(row_now.error());
    if (*row_now && (*row_now)->kind != program::PropertyValue::String) return fail(Errc::InvalidArgument, "the program's Geryon Provenance map doesn't hold text");
    program::ProvenanceRecords::AtAddress records;
    if (*row_now) records = program::ProvenanceRecords::parse_row((*row_now)->text).value_or(program::ProvenanceRecords::AtAddress{});
    if (record) {
      records[std::string(program::kAboutPatch)] = *record;
    } else if (records.erase(std::string(program::kAboutPatch)) == 0) {
      return {};
    }
    if (records.empty()) {
      if (!*row_now) return {};
      return remove_property(a, program::kProvenanceMap).transform([](bool) {});
    }
    program::PropertyValue value;
    value.map = std::string(program::kProvenanceMap);
    value.kind = program::PropertyValue::String;
    value.text = program::ProvenanceRecords::write_row(records);
    return set_property(a, value);
  };
  for (const Old& o : olds) {
    if (o.at == first) continue;
    if (auto r = write_row(o.at, std::nullopt); !r) return std::unexpected(r.error());
  }
  if (before == now) {
    // Back to what it was before any of them: nothing patched to keep.
    if (auto r = write_row(first, std::nullopt); !r) return std::unexpected(r.error());
    return out;
  }
  program::ProvenanceRecord record;
  record.source = options.source.empty() ? std::string("user") : options.source;
  record.note = notes;
  record.length = static_cast<std::int64_t>(length);
  record.previous = program::hex_bytes(before);
  record.hash = program::content_hash(program::hex_bytes(now));
  record.time = utc_now();
  record.ai = options.ai;
  record.reviewed = options.reviewed;
  record.model = options.model;
  record.client = options.client;
  record.run = options.run;
  record.reason = options.reason;
  if (auto r = write_row(first, record); !r) return std::unexpected(r.error());
  out.record = first;
  return out;
}

}  // namespace geryon::edit
