#include "geryon/search/references.hh"

#include <chrono>

#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "memory.hh"

namespace geryon::search {

using program::Address;
using program::AddressSet;

namespace {

constexpr std::uint64_t kChunk = 1 << 20;

class ReferenceSearch final : public Search {
 public:
  ReferenceSearch(const listing::ListingModel& model, ReferenceQuery query, const AddressSet& set, std::size_t max, std::uint64_t alignment, int size)
      : model_(model), query_(std::move(query)), ranges_(set.ranges()), max_(max), alignment_(alignment), size_(size) {
    for (const AddressSet::Range& r : ranges_) total_ += r.last.offset - r.first.offset + 1;
    space_ = query_.targets.first().space;
  }

  bool step(std::chrono::milliseconds budget) override {
    const auto until = std::chrono::steady_clock::now() + budget;
    const program::Program& p = model_.program();
    const bool big = p.big_endian();
    const int widest = std::max(query_.pointers ? size_ : 0, query_.image_relative ? 4 : 0);
    while (range_ < ranges_.size()) {
      const AddressSet::Range& r = ranges_[range_];
      const std::uint64_t length = r.last.offset - r.first.offset + 1;
      const std::uint64_t count = std::min(kChunk, length - offset_);
      // The chunk and what a value starting at its end runs into.
      const std::uint64_t read = std::min<std::uint64_t>(length - offset_, count + static_cast<std::uint64_t>(widest) - 1);
      buf_.resize(static_cast<std::size_t>(read));
      if (!detail::read_memory(p, Address{r.first.space, r.first.offset + offset_}, buf_)) {
        results_.problem = "couldn't read memory at " + Address{r.first.space, r.first.offset + offset_}.str();
        return false;
      }
      for (std::uint64_t i = 0; i < count; ++i) {
        const Address at{r.first.space, r.first.offset + offset_ + i};
        if (at.offset % alignment_ != 0) continue;
        if (query_.pointers && !look(at, i, size_, big, false)) return stop();
        if (query_.image_relative && !look(at, i, 4, big, true)) return stop();
      }
      done_ += count;
      offset_ += count;
      if (offset_ >= length) {
        ++range_;
        offset_ = 0;
      }
      percent_ = total_ == 0 ? 100 : static_cast<int>(100 * static_cast<double>(done_) / static_cast<double>(total_));
      if (std::chrono::steady_clock::now() >= until) return range_ < ranges_.size();
    }
    percent_ = 100;
    return false;
  }

 private:
  bool stop() {
    percent_ = 100;
    return false;
  }

  /// The value of `n` bytes at `i` in the buffer as a pointer or an image-base offset: a match
  /// if it's to one of the targets. False once the limit's passed.
  bool look(Address at, std::uint64_t i, int n, bool big, bool image_relative) {
    if (i + static_cast<std::uint64_t>(n) > buf_.size()) return true;
    std::uint64_t value = 0;
    for (int k = 0; k < n; ++k) value = (value << 8) | buf_[static_cast<std::size_t>(i + static_cast<std::uint64_t>(big ? k : n - 1 - k))];
    Address to;
    if (image_relative) {
      const Address base = model_.program().image_base();
      if (base.space == nullptr || value > base.space->max_offset() - base.offset) return true;
      to = Address{base.space, base.offset + value};
    } else {
      // A word-addressed space's pointers count words (getNewAddress(value * unitSize)).
      const std::uint64_t unit = std::max<std::uint64_t>(1, space_->word_size);
      if (value > space_->max_offset() / unit) return true;
      to = Address{space_, value * unit};
    }
    if (!query_.targets.contains(to)) return true;
    if (results_.matches.size() >= max_) {
      results_.more = true;
      return false;
    }
    Match m;
    m.address = at;
    m.length = static_cast<std::uint64_t>(n);
    m.to = to;
    m.field = image_relative ? "Image-relative" : "Pointer";
    bool stored = false;
    const auto& from = model_.references().from();
    if (auto it = from.find(at); it != from.end()) {
      for (const program::Reference& ref : it->second) stored = stored || ref.to == to;
    }
    m.value = stored ? 1 : 0;
    results_.matches.push_back(std::move(m));
    return true;
  }

  const listing::ListingModel& model_;
  ReferenceQuery query_;
  std::vector<AddressSet::Range> ranges_;
  std::size_t max_;
  std::uint64_t alignment_;
  int size_;
  const program::AddressSpace* space_ = nullptr;
  std::size_t range_ = 0;
  std::uint64_t offset_ = 0, total_ = 0, done_ = 0;
  std::vector<std::uint8_t> buf_;
};

}  // namespace

Result<std::unique_ptr<Search>> find_references(const listing::ListingModel& model, const ReferenceQuery& query, const Scope& scope, std::size_t max) {
  if (query.targets.empty()) return fail(Errc::InvalidArgument, "Choose what's pointed to: put the cursor on it or select it");
  if (!query.pointers && !query.image_relative) return fail(Errc::InvalidArgument, "Choose pointers, image-relative offsets or both");
  const program::AddressSpace* space = query.targets.first().space;
  if (space == nullptr) return fail(Errc::InvalidArgument, "the targets have no address space");
  // Ghidra reads a value the size of the targets' space: 2, 4 or 8 bytes, else its whole bytes.
  const int bits = space->bits;
  const int size = bits == 16 ? 2 : bits == 32 ? 4 : bits == 64 ? 8 : bits / 8;
  if (size < 1 || size > 8) return fail(Errc::Unsupported, "pointers into a space of " + std::to_string(bits) + " bits aren't searched for");
  std::uint64_t alignment = query.alignment;
  if (alignment == 0) alignment = static_cast<std::uint64_t>(std::max(1, model.sleigh().instruction_alignment()));
  return std::make_unique<ReferenceSearch>(model, query, memory_in(model.program(), scope), max, alignment, size);
}

}  // namespace geryon::search
