#include "geryon/search/scalars.hh"

#include <chrono>
#include <set>

#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"

namespace geryon::search {

using program::Address;
using program::AddressSet;
using Wide = ScalarQuery::Wide;

namespace {

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

Result<Wide> parse_value(std::string_view text) {
  std::string_view t = trim(text);
  bool negative = false;
  if (t.starts_with('-') || t.starts_with('+')) {
    negative = t.front() == '-';
    t.remove_prefix(1);
  }
  const bool hex = t.size() > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X');
  if (hex) t.remove_prefix(2);
  if (t.empty()) return fail(Errc::InvalidArgument, "'" + std::string(trim(text)) + "' isn't a number");
  Wide v = 0;
  const Wide limit = (static_cast<Wide>(1) << 64);  // past the largest unsigned 64-bit value
  for (char c : t) {
    int d = -1;
    if (c >= '0' && c <= '9') d = c - '0';
    if (hex && c >= 'a' && c <= 'f') d = c - 'a' + 10;
    if (hex && c >= 'A' && c <= 'F') d = c - 'A' + 10;
    if (d < 0) return fail(Errc::Parse, "'" + std::string(trim(text)) + "' isn't a number");
    v = v * (hex ? 16 : 10) + d;
    if (v >= limit) return fail(Errc::Parse, "a scalar has 64 bits at most: " + std::string(trim(text)));
  }
  if (negative && v > (static_cast<Wide>(1) << 63)) return fail(Errc::Parse, "a scalar has 64 bits at most: " + std::string(trim(text)));
  return negative ? -v : v;
}

/// A scalar's two readings at its width.
std::pair<Wide, Wide> readings(std::int64_t value, int bits, bool is_signed) {
  const int width = bits <= 0 || bits > 64 ? 64 : bits;
  const std::uint64_t mask = width == 64 ? ~std::uint64_t{0} : (std::uint64_t{1} << width) - 1;
  const std::uint64_t raw = static_cast<std::uint64_t>(value) & mask;
  std::int64_t as_signed = static_cast<std::int64_t>(raw);
  if (width < 64 && ((raw >> (width - 1)) & 1) != 0) as_signed = static_cast<std::int64_t>(raw | ~mask);
  (void)is_signed;
  return {static_cast<Wide>(as_signed), static_cast<Wide>(raw)};
}

class ScalarSearch final : public Search {
 public:
  ScalarSearch(listing::ListingModel& model, ScalarQuery query, const AddressSet& set, std::size_t max)
      : model_(model), query_(std::move(query)), ranges_(set.ranges()), max_(max) {
    if (!ranges_.empty()) cursor_ = ranges_.front().first;
  }

  bool step(std::chrono::milliseconds budget) override {
    const auto until = std::chrono::steady_clock::now() + budget;
    int visited = 0;
    while (range_ < ranges_.size()) {
      const AddressSet::Range& r = ranges_[range_];
      std::optional<Address> code, data;
      if (query_.instructions) code = model_.is_instruction(cursor_) ? std::optional<Address>(cursor_) : model_.next_instruction(cursor_);
      if (query_.data) {
        const auto& defined = model_.defined_data();
        if (auto it = defined.lower_bound(cursor_); it != defined.end()) data = it->first;
      }
      if (code && *code > r.last) code.reset();
      if (data && *data > r.last) data.reset();
      if (!code && !data) {
        if (++range_ < ranges_.size()) cursor_ = ranges_[range_].first;
        percent_ = static_cast<int>(100 * range_ / ranges_.size());
        continue;
      }
      const Address at = code && (!data || *code <= *data) ? *code : *data;
      if (!(code && at == *code ? instruction(at) : defined(at))) {
        percent_ = 100;
        return false;
      }
      if (at >= r.last) {
        if (++range_ < ranges_.size()) cursor_ = ranges_[range_].first;
      } else {
        cursor_ = Address{at.space, at.offset + 1};
      }
      if (++visited % 256 == 0) {
        percent_ = static_cast<int>(100 * range_ / ranges_.size());
        if (std::chrono::steady_clock::now() >= until) return true;
      }
    }
    percent_ = 100;
    return false;
  }

 private:
  [[nodiscard]] bool wanted(std::int64_t value, int bits, bool is_signed) const {
    const auto [s, u] = readings(value, bits, is_signed);
    for (const auto& [lo, hi] : query_.ranges) {
      if ((s >= lo && s <= hi) || (u >= lo && u <= hi)) return true;
    }
    return false;
  }

  bool add(Address at, std::uint64_t length, std::int64_t value, int bits, bool is_signed, const std::string& text, std::string field) {
    if (results_.matches.size() >= max_) {
      results_.more = true;
      return false;
    }
    Match m;
    m.address = at;
    m.length = std::max<std::uint64_t>(length, 1);
    m.value = value;
    m.bits = bits;
    m.is_signed = is_signed;
    m.text = text;
    m.field = std::move(field);
    results_.matches.push_back(std::move(m));
    return true;
  }

  bool instruction(Address at) {
    std::set<int> referenced;
    if (!query_.include_referenced) {
      const auto& from = model_.references().from();
      if (auto it = from.find(at); it != from.end()) {
        for (const program::Reference& ref : it->second) referenced.insert(ref.op);
      }
    }
    std::optional<std::string> text;
    for (const listing::ListingModel::ScalarOperand& s : model_.scalar_operands(at)) {
      if (referenced.contains(s.op) || !wanted(s.value, s.bits, s.is_signed)) continue;
      if (!text) text = model_.code_unit_text(at);
      if (!add(at, static_cast<std::uint64_t>(model_.instruction_length(at)), s.value, s.bits, s.is_signed, *text, "Operand " + std::to_string(s.op))) return false;
    }
    return true;
  }

  bool defined(Address at) {
    const auto& defined = model_.defined_data();
    const auto it = defined.find(at);
    if (it == defined.end()) return true;
    std::optional<std::string> text;
    for (const listing::ListingModel::DataScalar& s : model_.data_scalars(it->second)) {
      if (!wanted(s.value, s.bits, s.is_signed)) continue;
      if (!text) text = model_.code_unit_text(at);
      if (!add(s.address, static_cast<std::uint64_t>(s.length), s.value, s.bits, s.is_signed, *text, "Data")) return false;
    }
    return true;
  }

  listing::ListingModel& model_;
  ScalarQuery query_;
  std::vector<AddressSet::Range> ranges_;
  std::size_t max_;
  std::size_t range_ = 0;
  Address cursor_;
};

}  // namespace

Result<ScalarQuery> parse_scalars(std::string_view text) {
  ScalarQuery q;
  std::size_t start = 0;
  while (start <= text.size()) {
    std::size_t comma = text.find(',', start);
    if (comma == std::string_view::npos) comma = text.size();
    const std::string_view item = trim(text.substr(start, comma - start));
    start = comma + 1;
    if (item.empty()) continue;
    const std::size_t dots = item.find("..");
    if (dots == std::string_view::npos) {
      auto v = parse_value(item);
      if (!v) return std::unexpected(v.error());
      q.ranges.emplace_back(*v, *v);
      continue;
    }
    auto lo = parse_value(item.substr(0, dots));
    if (!lo) return std::unexpected(lo.error());
    auto hi = parse_value(item.substr(dots + 2));
    if (!hi) return std::unexpected(hi.error());
    if (*hi < *lo) return fail(Errc::Parse, "a range runs from low to high: " + std::string(item));
    q.ranges.emplace_back(*lo, *hi);
  }
  if (q.ranges.empty()) return fail(Errc::InvalidArgument, "Enter a value, a range (0x10..0xff) or a list");
  return q;
}

Result<std::unique_ptr<Search>> find_scalars(listing::ListingModel& model, const ScalarQuery& query, const Scope& scope, std::size_t max) {
  if (query.ranges.empty()) return fail(Errc::InvalidArgument, "Enter a value, a range (0x10..0xff) or a list");
  if (!query.instructions && !query.data) return fail(Errc::InvalidArgument, "Choose instructions, data or both");
  return std::make_unique<ScalarSearch>(model, query, addresses_in(model.program(), scope), max);
}

}  // namespace geryon::search
