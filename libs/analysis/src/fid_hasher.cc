// FidService.getHasher (shared with the library ingest): MessageDigestFidHasher over a program's
// functions. See fid.hh.

#include <algorithm>
#include <cstdint>
#include <optional>
#include <set>
#include <unordered_map>
#include <utility>
#include <vector>

#include "geryon/analysis/fid.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/formats/fid/fid.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"

namespace geryon::analysis {

namespace {
namespace fid = formats::fid;
using program::Address;
constexpr std::size_t kMaxCacheSize = 2000000;  // FidProgramSeeker.MAX_CACHE_SIZE
}  // namespace

/// FIDFixedSizeMRUCachingFactory's cache: a function's hash by its entry, null ones not kept.
struct FidHasher::Impl {
  explicit Impl(Manager& manager)
      : m_(manager), hasher_(manager.program().language().processor == "x86") {
    const std::size_t count = manager.model().functions().all().size();  // getFunctionCount
    cache_size_ = std::clamp<std::size_t>(count, 100, kMaxCacheSize);
  }

  /// FidHasherFactory.get: none where the function can't be hashed, or a byte of it read.
  std::optional<fid::HashQuad> hash(const program::Function& f, bool* unreadable) {
    if (unreadable != nullptr) *unreadable = false;
    if (const auto it = cache_.find(f.entry); it != cache_.end()) return it->second;
    auto quad = compute(f, unreadable);
    if (!quad) return std::nullopt;
    if (cache_.size() >= cache_size_) cache_.clear();  // the hashes don't change: a smaller cache only costs time
    cache_.emplace(f.entry, *quad);
    return quad;
  }

  /// The masks of a prototype, worked out from the first instruction met of it (SleighLanguage's
  /// cacheInstructionMasks, by the prototype's hash: the constructors it's made of).
  const lang::InstructionMasks* masks(const program::InstructionReader::Stored& st, std::uint64_t shape) {
    constexpr std::size_t kMostPrototypes = 1 << 16;
    if (const auto it = masks_.find(shape); it != masks_.end()) return it->second ? &*it->second : nullptr;
    if (masks_.size() >= kMostPrototypes) masks_.clear();
    auto m = m_.model().instruction_reader().masks(st);
    auto& slot = masks_[shape];
    if (m) slot = std::move(*m);  // SleighDebugLogger's parse failing leaves the prototype without
    return slot ? &*slot : nullptr;
  }

  /// MessageDigestFidHasher.hash over FunctionBodyFunctionExtentGenerator's extent: the body's
  /// instructions in address order.
  std::optional<fid::HashQuad> compute(const program::Function& f, bool* unreadable) {
    const auto unread = [&] {
      if (unreadable != nullptr) *unreadable = true;
      return std::nullopt;
    };
    listing::ListingModel& model = m_.model();
    program::InstructionReader& reader = model.instruction_reader();
    std::vector<const program::InstructionReader::Stored*> extent;
    std::vector<std::pair<Address, Address>> body = f.body;
    std::ranges::sort(body);
    for (const auto& [first, last] : body) {
      for (auto it = reader.all().lower_bound(first); it != reader.all().end() && it->first <= last; ++it) extent.push_back(&it->second);
    }
    if (extent.size() < static_cast<std::size_t>(fid::kShortHashCodeUnitLength)) return std::nullopt;
    const auto& from = model.references().from();
    const std::set<Address>& relocations = m_.relocations();
    hasher_.reset();
    for (const program::InstructionReader::Stored* st : extent) {
      auto in = reader.view(*st);
      if (!in) return unread();  // an instruction that doesn't parse can't be read
      const program::Instruction& instruction = **in;
      const std::vector<std::uint8_t> bytes = model.bytes(instruction.address, instruction.length);
      if (bytes.empty() && instruction.length > 0) return unread();  // MemoryAccessException
      fid::CodeUnit unit;
      unit.bytes = bytes;
      unit.length = instruction.length;
      unit.call = program::flow_type_info(instruction.flow_type()).call;
      const lang::InstructionMasks* m = masks(*st, instruction.shape);
      if (m != nullptr) unit.instruction_mask = &m->instruction;
      const auto refs = from.find(instruction.address);
      for (std::size_t ii = 0; ii < instruction.operands.size(); ++ii) {
        fid::Operand op;
        if (m != nullptr && ii < m->operands.size()) op.mask = &m->operands[ii];
        if (op.mask != nullptr) {
          for (const program::OpObject& o : instruction.operands[ii]) {
            switch (o.kind) {
              case program::OpObject::Kind::Scalar: op.objects.push_back({fid::OpObject::Kind::Scalar, o.scalar.signed_value()}); break;
              case program::OpObject::Kind::Register:
                op.objects.push_back({fid::OpObject::Kind::Register, static_cast<std::int64_t>(static_cast<std::int32_t>(o.reg->offset))});
                break;
              case program::OpObject::Kind::Address: op.objects.push_back({fid::OpObject::Kind::Address, 0}); break;
              case program::OpObject::Kind::Text: op.objects.push_back({fid::OpObject::Kind::Other, 0}); break;
              case program::OpObject::Kind::Char: break;  // getOpObjects leaves the characters out
            }
          }
          // getOperandType: SCALAR for a constant handle, ADDRESS for a memory one or where the
          // operand's primary reference is to the stack, an external or memory.
          const bool dynamic = ii < instruction.op_dynamic.size() && instruction.op_dynamic[ii];
          op.scalar_type = !dynamic && ii < instruction.op_scalar.size() && instruction.op_scalar[ii].has_value();
          op.address_type = !dynamic && ii < instruction.op_address.size() && instruction.op_address[ii].has_value();
          if (!op.address_type && refs != from.end()) {
            for (const program::Reference& r : refs->second) {
              if (!r.primary || r.op != static_cast<int>(ii) || r.to.space == nullptr) continue;
              const program::AddressSpace& space = *r.to.space;
              op.address_type = space.is_stack() || space.type == program::SpaceType::External || space.is_memory();
              break;  // getPrimaryReference's
            }
          }
          // hasRelocation over what the operand's mask covers.
          if (const auto range = fid::relocation_range(*op.mask, instruction.length)) {
            const Address lo{instruction.address.space, instruction.address.offset + static_cast<std::uint64_t>(range->first)};
            const Address hi{instruction.address.space, instruction.address.offset + static_cast<std::uint64_t>(range->second)};
            const auto it = relocations.lower_bound(lo);
            op.relocated = it != relocations.end() && *it <= hi;
          }
        }
        unit.operands.push_back(std::move(op));
      }
      if (!hasher_.add(unit)) break;
    }
    return hasher_.finish();
  }

  Manager& m_;
  fid::Hasher hasher_;
  std::size_t cache_size_ = 100;
  struct AddressHash {
    [[nodiscard]] std::size_t operator()(const Address& a) const noexcept {
      return std::hash<std::uint64_t>{}(a.offset * 0x9e3779b97f4a7c15ULL) ^ std::hash<const void*>{}(a.space);
    }
  };
  std::unordered_map<Address, fid::HashQuad, AddressHash> cache_;
  std::unordered_map<std::uint64_t, std::optional<lang::InstructionMasks>> masks_;
};

FidHasher::FidHasher(Manager& manager) : impl_(std::make_unique<Impl>(manager)) {}
FidHasher::~FidHasher() = default;
std::optional<formats::fid::HashQuad> FidHasher::hash(const program::Function& f, bool* unreadable) { return impl_->hash(f, unreadable); }

}  // namespace geryon::analysis
