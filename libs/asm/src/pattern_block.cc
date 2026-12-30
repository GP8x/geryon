#include "geryon/asm/pattern_block.hh"

#include <algorithm>

namespace geryon::assembler {

namespace {

/// checkRead: an absent byte reads as `def`.
int check_read(const std::vector<std::int8_t>& arr, int idx, int def) {
  if (idx >= static_cast<int>(arr.size()) || idx < 0) return 0xff & def;
  return 0xff & arr[static_cast<std::size_t>(idx)];
}

std::int8_t b8(std::int64_t v) { return static_cast<std::int8_t>(static_cast<std::uint8_t>(v & 0xff)); }

}  // namespace

int compare_arrays(std::span<const std::int8_t> a, std::span<const std::int8_t> b) {
  const int result = static_cast<int>(a.size()) - static_cast<int>(b.size());
  if (result != 0) return result;
  for (std::size_t i = 0; i < a.size(); ++i) {
    const int r = static_cast<int>(a[i]) - static_cast<int>(b[i]);
    if (r != 0) return r;
  }
  return 0;
}

PatternBlock::PatternBlock(int offset, std::vector<std::int8_t> mask, std::vector<std::int8_t> vals) : offset_(offset), mask_(std::move(mask)), vals_(std::move(vals)) {}

PatternBlock::PatternBlock(int offset, int capacity)
    : offset_(offset), mask_(static_cast<std::size_t>(std::max(capacity, 0))), vals_(static_cast<std::size_t>(std::max(capacity, 0))) {}

PatternBlock PatternBlock::from_bytes(int offset, std::vector<std::int8_t> vals) {
  std::vector<std::int8_t> mask(vals.size(), static_cast<std::int8_t>(-1));
  return {offset, std::move(mask), std::move(vals)};
}

PatternBlock PatternBlock::from_mask_and_vals(std::vector<std::int8_t> mask, std::vector<std::int8_t> vals) { return {0, std::move(mask), std::move(vals)}; }

std::optional<PatternBlock> PatternBlock::from_pattern(const Sla* block, int min_len) {
  if (block == nullptr || block->always_true) return PatternBlock(0, min_len);
  if (block->always_false) return std::nullopt;
  const int offset = block->offset;
  const int nzlen = std::max(block->offset + block->nonzero, min_len) - offset;
  const int capacity = static_cast<int>(block->maskvec.size()) * 4;
  const int datlen = std::min(nzlen, capacity);
  const auto bytes_of = [&](const std::vector<std::uint32_t>& vec) {
    std::vector<std::int8_t> out(static_cast<std::size_t>(std::max(nzlen, 0)));
    for (int i = 0; i < datlen; ++i) {
      const std::uint32_t word = vec[static_cast<std::size_t>(i / 4)];
      out[static_cast<std::size_t>(i)] = static_cast<std::int8_t>(static_cast<std::uint8_t>(word >> (8 * (3 - i % 4))));
    }
    return out;
  };
  return PatternBlock(offset, bytes_of(block->maskvec), bytes_of(block->valvec));
}

PatternBlock PatternBlock::from_field(const FieldPlace& field, MaskedLong val) {
  const int size = field.byte_end - field.byte_start + 1;
  val = val.mask(field.max_value);
  try {
    val = val.inv_shift_right_logical(field.shift);
  } catch (const SolverError& e) {
    throw AssertionFailed(std::string("ghidra.app.plugin.assembler.sleigh.expr.SolverException: ") + e.what());
  }
  if (!field.big_endian) val = val.byte_swap(size);
  std::vector<std::int8_t> mask(static_cast<std::size_t>(std::max(size, 0))), vals(static_cast<std::size_t>(std::max(size, 0)));
  std::int64_t lmsk = val.mask(), lval = val.value();
  for (int i = size - 1; i >= 0; --i) {
    mask[static_cast<std::size_t>(i)] = b8(lmsk);
    vals[static_cast<std::size_t>(i)] = b8(lval);
    lmsk = jsar(lmsk, 8);
    lval = jsar(lval, 8);
  }
  return {field.byte_start, std::move(mask), std::move(vals)};
}

PatternBlock PatternBlock::shift(int amount) const {
  if (amount == 0) return *this;
  return {offset_ + amount, mask_, vals_};
}

PatternBlock PatternBlock::truncate(int amount) const {
  if (amount == 0) return *this;
  if (offset_ >= amount) return {offset_ - amount, mask_, vals_};
  const int cut = amount - offset_;
  if (cut >= static_cast<int>(mask_.size())) return nop();
  return {0, std::vector<std::int8_t>(mask_.begin() + cut, mask_.end()), std::vector<std::int8_t>(vals_.begin() + cut, vals_.end())};
}

std::optional<PatternBlock> PatternBlock::combine(const PatternBlock& that) const {
  // A conflict first, without building anything: over the overlap, the bits both define differ.
  const int lo = std::max(offset_, that.offset_);
  const int hi = std::min(length(), that.length());
  for (int at = lo; at < hi; ++at) {
    const auto i = static_cast<std::size_t>(at - offset_), j = static_cast<std::size_t>(at - that.offset_);
    const int both = mask_[i] & that.mask_[j];
    if ((both & vals_[i]) != (both & that.vals_[j])) return std::nullopt;
  }
  const int new_offset = std::min(offset_, that.offset_);
  const int buflen = std::max(length(), that.length()) - new_offset;
  std::vector<std::int8_t> new_mask(static_cast<std::size_t>(buflen)), new_vals(static_cast<std::size_t>(buflen));
  int diff = offset_ - new_offset;
  for (std::size_t i = 0; i < mask_.size(); ++i) {
    new_mask[static_cast<std::size_t>(diff) + i] = mask_[i];
    new_vals[static_cast<std::size_t>(diff) + i] = vals_[i];
  }
  diff = that.offset_ - new_offset;
  for (std::size_t i = 0; i < that.mask_.size(); ++i) {
    new_mask[static_cast<std::size_t>(diff) + i] = static_cast<std::int8_t>(new_mask[static_cast<std::size_t>(diff) + i] | that.mask_[i]);
    new_vals[static_cast<std::size_t>(diff) + i] = static_cast<std::int8_t>(new_vals[static_cast<std::size_t>(diff) + i] | that.vals_[i]);
  }
  return PatternBlock(new_offset, std::move(new_mask), std::move(new_vals));
}

PatternBlock::Relation PatternBlock::relate(const PatternBlock& that) const {
  Relation r;
  const int lo = std::min(offset_, that.offset_);
  const int hi = std::max(length(), that.length());
  r.equals_this = r.equals_that = true;
  for (int at = lo; at < hi; ++at) {
    const int pm = check_read(mask_, at - offset_, 0), pv = check_read(vals_, at - offset_, 0);
    const int sm = check_read(that.mask_, at - that.offset_, 0), sv = check_read(that.vals_, at - that.offset_, 0);
    // combine's check is over the bytes both hold.
    const bool both = at >= offset_ && at < length() && at >= that.offset_ && at < that.length();
    if (both && ((pm & sm & pv) != (pm & sm & sv))) return {};
    const int cm = pm | sm, cv = pv | sv;
    if (cm != pm || cv != pv) r.equals_this = false;
    if (cm != sm || cv != sv) r.equals_that = false;
  }
  r.combines = true;
  return r;
}

PatternBlock PatternBlock::assign(const PatternBlock& that) const {
  const int new_offset = std::min(offset_, that.offset_);
  const int buflen = std::max(length(), that.length()) - new_offset;
  std::vector<std::int8_t> new_mask(static_cast<std::size_t>(buflen)), new_vals(static_cast<std::size_t>(buflen));
  int diff = offset_ - new_offset;
  for (std::size_t i = 0; i < mask_.size(); ++i) {
    new_mask[static_cast<std::size_t>(diff) + i] = mask_[i];
    new_vals[static_cast<std::size_t>(diff) + i] = vals_[i];
  }
  diff = that.offset_ - new_offset;
  for (std::size_t i = 0; i < that.mask_.size(); ++i) {
    const std::int8_t m = that.mask_[i];
    const auto clear = static_cast<std::int8_t>(~m);
    auto& nm = new_mask[static_cast<std::size_t>(diff) + i];
    auto& nv = new_vals[static_cast<std::size_t>(diff) + i];
    nm = static_cast<std::int8_t>(nm | m);
    nv = static_cast<std::int8_t>((that.vals_[i] & m) | (nv & clear));
  }
  return {new_offset, std::move(new_mask), std::move(new_vals)};
}

PatternBlock PatternBlock::invert_mask() const {
  std::vector<std::int8_t> m(mask_.size());
  for (std::size_t i = 0; i < m.size(); ++i) m[i] = static_cast<std::int8_t>(~mask_[i]);
  return {offset_, std::move(m), vals_};
}

PatternBlock PatternBlock::write_context_op(const ContextOpPlace& cop, const MaskedLong& val) const {
  std::int64_t vval = val.value(), vmsk = val.mask();
  std::int64_t cmsk = static_cast<std::int64_t>(cop.mask) & 0xffffffffLL;
  vval = jshl(vval, cop.shift);
  vmsk = jshl(vmsk, cop.shift);
  vval &= cmsk;
  vmsk &= cmsk;
  const int idx = cop.word;
  const int new_offset = std::min(idx * 4, offset_);
  const int length = std::max(idx * 4 + 4, this->length());
  std::vector<std::int8_t> new_mask(static_cast<std::size_t>(length - new_offset)), new_vals(static_cast<std::size_t>(length - new_offset));
  std::copy(mask_.begin(), mask_.end(), new_mask.begin() + (offset_ - new_offset));
  std::copy(vals_.begin(), vals_.end(), new_vals.begin() + (offset_ - new_offset));
  for (int i = 3; i >= 0; --i) {
    // Java's index ignores the new offset: out of the array, its exception.
    const int at = idx * 4 + i;
    if (at < 0 || at >= static_cast<int>(new_mask.size())) {
      throw JavaException("ArrayIndexOutOfBoundsException", "Index " + std::to_string(at) + " out of bounds for length " + std::to_string(new_mask.size()));
    }
    auto& m = new_mask[static_cast<std::size_t>(at)];
    auto& v = new_vals[static_cast<std::size_t>(at)];
    m = static_cast<std::int8_t>(m & (~cmsk & 0xff));
    m = static_cast<std::int8_t>(m | (vmsk & 0xff));
    v = static_cast<std::int8_t>(v & (~cmsk & 0xff));
    v = static_cast<std::int8_t>(v | (vval & 0xff));
    vval = jsar(vval, 8);
    vmsk = jsar(vmsk, 8);
    cmsk = jsar(cmsk, 8);
  }
  return {new_offset, std::move(new_mask), std::move(new_vals)};
}

MaskedLong PatternBlock::read_context_op(const ContextOpPlace& cop) const {
  const int idx = cop.word;
  const std::int64_t cmsk = static_cast<std::int64_t>(cop.mask) & 0xffffffffLL;
  std::int64_t lmsk = 0;
  for (int i = 0; i < 4; ++i) lmsk = jshl(lmsk, 8) | check_read(mask_, idx * 4 + i - offset_, 0);
  const std::int64_t rmsk = lmsk & cmsk;
  if (rmsk == 0) return MaskedLong::UNKS;
  std::int64_t rval = 0;
  for (int i = 0; i < 4; ++i) rval = jshl(rval, 8) | check_read(vals_, idx * 4 + i - offset_, 0);
  return {jshr(rmsk, cop.shift), jshr(rval, cop.shift)};
}

PatternBlock PatternBlock::write_context_commit_mask(int word, std::int32_t imsk) const {
  std::vector<std::int8_t> new_mask = mask_;
  for (int i = 3; i >= 0; --i) {
    const int index = word * 4 + i - offset_;
    if (index < static_cast<int>(new_mask.size()) && index >= 0) new_mask[static_cast<std::size_t>(index)] = static_cast<std::int8_t>(new_mask[static_cast<std::size_t>(index)] | imsk);
    imsk = jisar(imsk, 8);
  }
  return {offset_, std::move(new_mask), vals_};
}

PatternBlock PatternBlock::mask_out(const PatternBlock& other) const {
  std::vector<std::int8_t> new_mask = mask_, new_vals = vals_;
  for (int i = offset_; i < std::min(length(), other.length()); ++i) {
    if (i < offset_ || i < other.offset_) continue;
    const auto keep = static_cast<std::int8_t>(~other.mask_[static_cast<std::size_t>(i - other.offset_)] & 0xff);
    new_mask[static_cast<std::size_t>(i - offset_)] = static_cast<std::int8_t>(new_mask[static_cast<std::size_t>(i - offset_)] & keep);
    new_vals[static_cast<std::size_t>(i - offset_)] = static_cast<std::int8_t>(new_vals[static_cast<std::size_t>(i - offset_)] & keep);
  }
  return {offset_, std::move(new_mask), std::move(new_vals)};
}

PatternBlock PatternBlock::mask_out(const ContextOpPlace& cop) const {
  std::vector<std::int8_t> new_mask = mask_, new_vals = vals_;
  std::int32_t imsk = cop.mask;
  for (int i = 3; i >= 0; --i) {
    const auto bmsk = static_cast<std::int8_t>(~(imsk & 0xff));
    const int index = cop.word * 4 + i - offset_;
    if (index < static_cast<int>(new_mask.size()) && index >= 0) {
      new_mask[static_cast<std::size_t>(index)] = static_cast<std::int8_t>(new_mask[static_cast<std::size_t>(index)] & bmsk);
      new_vals[static_cast<std::size_t>(index)] = static_cast<std::int8_t>(new_vals[static_cast<std::size_t>(index)] & bmsk);
    }
    imsk = jisar(imsk, 8);
  }
  return {offset_, std::move(new_mask), std::move(new_vals)};
}

PatternBlock PatternBlock::fill_mask() const { return {offset_, std::vector<std::int8_t>(mask_.size(), static_cast<std::int8_t>(-1)), vals_}; }

bool PatternBlock::is_full_mask() const {
  if (offset_ != 0) return false;
  return std::ranges::all_of(mask_, [](std::int8_t m) { return m == static_cast<std::int8_t>(-1); });
}

bool PatternBlock::is_zero() const { return is_full_mask() && std::ranges::all_of(vals_, [](std::int8_t v) { return v == 0; }); }

std::int64_t PatternBlock::read_val_bytes(int start, int len) const {
  std::int64_t res = 0;
  for (int i = 0; i < len; ++i) {
    res = jshl(res, 8);
    const int index = start + i - offset_;
    if (0 <= index && index < static_cast<int>(vals_.size())) res |= 0xff & vals_[static_cast<std::size_t>(index)];
  }
  return res;
}

std::int64_t PatternBlock::read_mask_bytes(int start, int len) const {
  std::int64_t res = 0;
  for (int i = 0; i < len; ++i) {
    res = jshl(res, 8);
    const int index = start + i - offset_;
    if (0 <= index && index < static_cast<int>(mask_.size())) res |= 0xff & mask_[static_cast<std::size_t>(index)];
  }
  return res;
}

int PatternBlock::specificity() const {
  int result = 0;
  for (const std::int8_t m : mask_) result += std::popcount(static_cast<std::uint8_t>(m));
  return result;
}

std::vector<std::int8_t> PatternBlock::vals_all() const {
  std::vector<std::int8_t> out(static_cast<std::size_t>(offset_), 0);
  out.insert(out.end(), vals_.begin(), vals_.end());
  return out;
}

std::int32_t PatternBlock::count_possible_vals() const {
  int count0 = 0;
  for (const std::int8_t m : mask_) count0 += 8 - std::popcount(static_cast<std::uint8_t>(m));
  return jishl(1, count0);
}

void PatternBlock::possible_vals(std::size_t limit, const std::function<void(std::span<const std::int8_t>)>& take) const {
  std::vector<std::int8_t> cur = vals_;
  const std::int32_t max = count_possible_vals();
  for (std::int32_t c = 0; c < max && static_cast<std::size_t>(c) < limit; ++c) {
    std::int32_t cm = max >> 1;
    for (std::size_t i = 0; i < mask_.size(); ++i) {
      auto m = static_cast<std::int8_t>(mask_[i]);
      for (int j = 0; j < 8; ++j) {
        if ((m & 0x80) == 0) {
          const auto b = static_cast<std::int8_t>(0x80 >> j);
          cur[i] = (c & cm) == 0 ? static_cast<std::int8_t>(cur[i] & ~b) : static_cast<std::int8_t>(cur[i] | b);
          cm >>= 1;
        }
        m = static_cast<std::int8_t>(m << 1);
      }
    }
    take(cur);
  }
}

std::vector<std::uint8_t> PatternBlock::to_bytes(int n) const {
  // BigInteger(1, vals) shifted by (n - length()) bytes: the offset's zeros and the values, cut or
  // padded with zeros on the right to n bytes.
  std::vector<std::uint8_t> out(static_cast<std::size_t>(std::max(n, 0)));
  for (std::size_t i = 0; i < vals_.size(); ++i) {
    const std::size_t at = static_cast<std::size_t>(offset_) + i;
    if (at < out.size()) out[at] = static_cast<std::uint8_t>(vals_[i]);
  }
  return out;
}

bool PatternBlock::equals(const PatternBlock& that) const {
  const int ck_offset = std::min(offset_, that.offset_);
  const int len = std::max(length(), that.length());
  for (int i = ck_offset; i < len; ++i) {
    if (check_read(mask_, i - offset_, 0) != check_read(that.mask_, i - that.offset_, 0)) return false;
    if (check_read(vals_, i - offset_, 0) != check_read(that.vals_, i - that.offset_, 0)) return false;
  }
  return true;
}

std::int32_t PatternBlock::hash() const {
  std::int32_t result = offset_;
  for (std::size_t i = 0; i < mask_.size(); ++i) {
    result = jfold(result, mask_[i]);
    result = jfold(result, vals_[i]);
  }
  return result;
}

int PatternBlock::compare(const PatternBlock& that) const {
  int r = offset_ - that.offset_;
  if (r != 0) return r;
  r = compare_arrays(mask_, that.mask_);
  if (r != 0) return r;
  return compare_arrays(vals_, that.vals_);
}

std::string PatternBlock::str() const {
  std::string sb;
  for (int i = 0; i < offset_; ++i) sb += "SS:";
  if (mask_.empty()) {
    if (sb.empty()) return "[]";
    sb.pop_back();
    return sb;
  }
  for (std::size_t i = 0; i < mask_.size(); ++i) {
    if (i != 0) sb += ':';
    sb += masked_hex(mask_[i], vals_[i], 2, false, 0, {});
  }
  return sb;
}

}  // namespace geryon::assembler
