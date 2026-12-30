#include "geryon/search/strings.hh"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <set>

#include "geryon/base/java_char.hh"
#include "geryon/search/charsets.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "memory.hh"

namespace geryon::search {

using program::Address;
using program::AddressSet;

std::string_view status_name(StringStatus status) {
  switch (status) {
    case StringStatus::Defined: return "defined";
    case StringStatus::Undefined: return "undefined";
    case StringStatus::Partial: return "partial";
    case StringStatus::Conflict: return "conflict";
  }
  return "?";
}

namespace {

constexpr std::uint64_t kChunk = 1 << 20;
constexpr std::uint64_t kBuffer = 1024;      // MemoryBufferImpl.DEFAULT_BUFSIZE

/// AsciiCharSetRecognizer: printable ASCII, tab, CR and LF.
bool ascii_char(std::uint32_t v) { return (v >= 0x20 && v <= 0x7e) || v == '\t' || v == '\n' || v == '\r'; }


/// A MinLengthCharSequenceMatcher over units of a width from an offset, a range at a time.
struct Matcher {
  int width = 1, offset = 0, char_alignment = 1;
  const char* type = "string";
  bool in_run = false;
  std::uint64_t start_unit = 0, count = 0;
};

struct Found {
  std::uint64_t start = 0, length = 0;  // bytes from the range's start, the terminator counted
  std::string type;
  bool terminated = false;
  std::optional<std::u32string> value;  ///< a charset's: StringDataInstance's value
  std::optional<Address> at;            ///< a charset's: where it starts
};

class StringSearch final : public Search {
 public:
  StringSearch(listing::ListingModel& model, StringQuery query, const AddressSet& set, std::size_t max)
      : model_(model), query_(std::move(query)), ranges_(set.ranges()), max_(max), big_(model.program().big_endian()) {
    for (const AddressSet::Range& r : ranges_) total_ += static_cast<double>(r.last.offset - r.first.offset) + 1;
  }

  bool step(std::chrono::milliseconds budget) override {
    const auto until = std::chrono::steady_clock::now() + budget;
    while (range_ < ranges_.size()) {
      if (!range_started_) start_range();
      const AddressSet::Range& r = ranges_[range_];
      const std::uint64_t length = range_first_.offset <= r.last.offset ? r.last.offset - range_first_.offset + 1 : 0;
      if (offset_ < length) {
        if (!chunk(length)) return stop();
      } else {
        if (!range_ended_) {
          end_range();
          range_ended_ = true;
        }
        // Encoded Strings' charsets, a slice at a time.
        while (enc_charset_ < query_.charsets.size()) {
          if (!encoded(query_.charsets[enc_charset_], until)) return true;
          ++enc_charset_;
          enc_started_ = false;
        }
        if (!emit()) return stop();
        ++range_;
        range_started_ = false;
      }
      percent_ = total_ <= 0 ? 100 : static_cast<int>(std::min(99.0, 100 * (done_ + static_cast<double>(offset_)) / total_));
      if (std::chrono::steady_clock::now() >= until) return true;
    }
    percent_ = 100;
    return false;
  }

 private:
  bool stop() {
    percent_ = 100;
    return false;
  }

  void start_range() {
    const AddressSet::Range& r = ranges_[range_];
    // AbstractStringSearcher: the range's start rounded up to the alignment (its absolute offset).
    const auto align = static_cast<std::uint64_t>(std::max(1, query_.alignment));
    std::uint64_t first = r.first.offset;
    if (first % align != 0) first += align - first % align;
    range_first_ = Address{r.first.space, first};
    offset_ = 0;
    window_.reset();
    range_ended_ = false;
    enc_charset_ = 0;
    enc_started_ = false;
    found_.clear();
    matchers_.clear();
    if (first <= r.last.offset && query_.ascii) {
      // StringSearcher's matchers, as all char sizes go: UTF-8 bytes; UTF-16 from 0, and from 1
      // when unaligned; UTF-32 from 0, 2 (alignment 1 or 2), 1 and 3 (alignment 1).
      // PascalStringSearcher's: UTF-8, and UTF-16 only where wchar_t is 2 bytes.
      const int a = std::max(1, query_.alignment);
      const auto add = [&](int width, int from, const char* type) { matchers_.push_back({width, from, std::max(a / width, 1), type}); };
      add(1, 0, "string");
      if (!query_.pascal || model_.types().organization().wchar_size == 2) {
        add(2, 0, "unicode");
        if (a == 1) add(2, 1, "unicode");
      }
      if (!query_.pascal) {
        add(4, 0, "unicode32");
        if (a <= 2) add(4, 2, "unicode32");
        if (a == 1) {
          add(4, 1, "unicode32");
          add(4, 3, "unicode32");
        }
      }
    }
    range_started_ = true;
  }

  /// The units of every matcher that start in this chunk, and the encoded charsets' runs.
  bool chunk(std::uint64_t length) {
    const std::uint64_t count = std::min(kChunk, length - offset_);
    const std::uint64_t read = std::min<std::uint64_t>(length - offset_, count + 3);
    buf_.assign(static_cast<std::size_t>(read), 0xff);
    // AbstractStringSearcher.getByte through MemoryBufferImpl: a byte its window holds, or a read
    // of 1024 from it can; -1 where neither can.
    for (std::uint64_t i = 0; i < read;) {
      const std::uint64_t at = offset_ + i;
      if (!window_ || at < window_->first || at > window_->second) {
        const std::optional<std::uint64_t> n = model_.program().readable_count(Address{range_first_.space, range_first_.offset + at}, kBuffer);
        if (!n) {
          ++i;
          continue;
        }
        window_ = std::pair{at, at + *n - 1};
      }
      const std::uint64_t run = std::min(window_->second - at + 1, read - i);
      if (!detail::read_memory(model_.program(), Address{range_first_.space, range_first_.offset + at}, std::span(buf_).subspan(static_cast<std::size_t>(i), static_cast<std::size_t>(run)))) {
        std::fill_n(buf_.begin() + static_cast<std::ptrdiff_t>(i), static_cast<std::ptrdiff_t>(run), std::uint8_t{0xff});
      }
      i += run;
    }
    for (Matcher& m : matchers_) {
      const auto w = static_cast<std::uint64_t>(m.width);
      // The first unit of this matcher starting in the chunk.
      std::uint64_t unit = offset_ <= static_cast<std::uint64_t>(m.offset) ? 0 : (offset_ - static_cast<std::uint64_t>(m.offset) + w - 1) / w;
      for (;; ++unit) {
        const std::uint64_t at = static_cast<std::uint64_t>(m.offset) + unit * w;
        if (at >= offset_ + count || at + w > length) break;
        const std::size_t i = static_cast<std::size_t>(at - offset_);
        std::uint32_t v = 0;
        for (std::uint64_t k = 0; k < w; ++k) v = (v << 8) | buf_[i + static_cast<std::size_t>(big_ ? k : w - 1 - k)];
        feed(m, unit, v);
      }
    }
    offset_ += count;
    return true;
  }

  void feed(Matcher& m, std::uint64_t unit, std::uint32_t v) {
    if (ascii_char(v)) {
      if (!m.in_run && unit % static_cast<std::uint64_t>(m.char_alignment) == 0) {
        m.in_run = true;
        m.start_unit = unit;
        m.count = 0;
      }
      if (m.in_run) ++m.count;
      return;
    }
    if (m.in_run) end_run(m, v == 0);
  }

  void end_run(Matcher& m, bool terminated) {
    m.in_run = false;
    if (m.count < static_cast<std::uint64_t>(query_.min_length)) return;
    const auto w = static_cast<std::uint64_t>(m.width);
    const Found run{static_cast<std::uint64_t>(m.offset) + m.start_unit * w, (m.count + (terminated ? 1 : 0)) * w, m.type, terminated};
    if (query_.pascal) {
      if (std::optional<Found> p = pascal(run)) found_.push_back(std::move(*p));
      return;
    }
    if (query_.null_terminated && !terminated) return;
    found_.push_back(run);
  }

  /// `n` bytes (1 or 2) at `at` bytes from the range's start as MemBuffer.getByte (unsigned) and
  /// getShort (signed) read them; none outside the range or memory.
  std::optional<std::int64_t> read_at(std::int64_t at, int n) {
    if (at < 0) return std::nullopt;
    const Address a{range_first_.space, range_first_.offset + static_cast<std::uint64_t>(at)};
    if (model_.program().readable_count(a, static_cast<std::uint64_t>(n)) != static_cast<std::uint64_t>(n)) return std::nullopt;
    std::uint8_t b[2] = {};
    if (!detail::read_memory(model_.program(), Address{range_first_.space, range_first_.offset + static_cast<std::uint64_t>(at)}, std::span(b, static_cast<std::size_t>(n)))) {
      return std::nullopt;
    }
    if (n == 1) return b[0];
    return static_cast<std::int16_t>(big_ ? (b[0] << 8) | b[1] : (b[1] << 8) | b[0]);
  }

  /// PascalUtil.findPascalSequence: a run with a length that counts its characters, before it
  /// (2 bytes; 1 or 2 bytes, a byte back, when unaligned) or in its first characters. The 1-byte
  /// lengths are only for 1-byte characters; a terminator is left out.
  std::optional<Found> pascal(const Found& run) {
    const auto start = static_cast<std::int64_t>(run.start);
    const auto length = static_cast<std::int64_t>(run.length);
    const std::int64_t end = start + length - 1;
    const bool unicode = run.type == "unicode";
    const int width = unicode ? 2 : 1;
    // checkForPascal{Unicode,Ascii,255Ascii}Sequence.
    const auto check = [&](std::int64_t offset, int field, const char* type) -> std::optional<Found> {
      const std::int64_t at = start + offset;
      const std::optional<std::int64_t> count = read_at(at, field);
      if (!count) return std::nullopt;
      std::int64_t chars = (length - offset - field) / width;
      if (run.terminated) --chars;
      if (*count != chars) return std::nullopt;
      const std::int64_t last = run.terminated ? end - width : end;
      return Found{static_cast<std::uint64_t>(at), static_cast<std::uint64_t>(last - at + 1), type, false};
    };
    if (unicode) {
      if (auto p = check(-2, 2, "PascalUnicode")) return p;
      return check(0, 2, "PascalUnicode");
    }
    if (auto p = check(-2, 2, "PascalString")) return p;
    if (query_.alignment == 1) {
      if (auto p = check(-1, 1, "PascalString255")) return p;
      if (auto p = check(-1, 2, "PascalString")) return p;
    }
    if (auto p = check(0, 1, "PascalString255")) return p;
    return check(0, 2, "PascalString");
  }

  void end_range() {
    for (Matcher& m : matchers_) {
      if (m.in_run) end_run(m, false);
    }
    const AddressSet::Range& r = ranges_[range_];
    const std::uint64_t length = range_first_.offset <= r.last.offset ? r.last.offset - range_first_.offset + 1 : 0;
    done_ += static_cast<double>(length);
  }

  /// UndefinedStringIterator over the range's undefined addresses, as EncodedStringsTableModel
  /// reads each string and EncodedStringsRow.matches filters it.
  /// Until `until`: whether it's done with the range.
  bool encoded(const std::string& name, std::chrono::steady_clock::time_point until) {
    // The range from its own start: String Search's alignment isn't Encoded Strings'.
    const AddressSet::Range& r = ranges_[range_];
    const Address base = r.first;
    const std::uint64_t length = r.last.offset - base.offset + 1;
    const std::uint64_t char_size = name.starts_with("UTF-16") ? 2 : name.starts_with("UTF-32") ? 4 : 1;
    const auto align = static_cast<std::uint64_t>(query_.align_start ? std::max(1, model_.types().size_alignment(static_cast<int>(char_size))) : 1);
    const program::Program& p = model_.program();
    const auto addr = [&](std::uint64_t off) { return Address{base.space, base.offset + off}; };
    // listing.getUndefinedRanges: the runs no instruction or data covers, by offset in the range.
    std::vector<std::pair<std::uint64_t, std::uint64_t>>& runs = enc_runs_;
    std::size_t& run = enc_run_;
    std::uint64_t& at = enc_at_;
    if (!enc_started_) {
      enc_started_ = true;
      runs.clear();
      std::uint64_t cursor = 0;
      if (const std::optional<listing::ListingModel::DefinedUnit> u = model_.defined_unit(addr(0)); u && u->first < addr(0)) {
        cursor = u->last.offset - base.offset + 1;
      }
      for (const listing::ListingModel::DefinedUnit& u : model_.defined_units(addr(0), addr(length - 1))) {
        const std::uint64_t first = u.first.offset - base.offset, last = std::min(u.last.offset - base.offset, length - 1);
        if (first > cursor) runs.emplace_back(cursor, first - 1);
        cursor = std::max(cursor, last + 1);
      }
      if (cursor < length) runs.emplace_back(cursor, length - 1);
      run = 0;
      at = runs.empty() ? 0 : runs[0].first;
    }
    // Memory.getBytes: how many of `n` bytes from `off` it reads; none where it throws.
    const auto read = [&](std::uint64_t off, std::uint64_t n) { return p.readable_count(addr(off), n); };
    const auto byte_at = [&](std::uint64_t off) -> std::optional<std::uint8_t> {
      std::uint8_t b = 0;
      if (read(off, 1) != 1 || !detail::read_memory(p, addr(off), std::span(&b, 1))) return std::nullopt;
      return b;
    };
    const auto bytes_at = [&](std::uint64_t off, std::uint64_t n, std::vector<std::uint8_t>& out) -> std::optional<std::uint64_t> {
      const std::optional<std::uint64_t> got = read(off, n);
      if (!got || *got == 0) return std::nullopt;
      out.assign(static_cast<std::size_t>(*got), 0);
      if (!detail::read_memory(p, addr(off), out)) return std::nullopt;
      return got;
    };
    // getNextRefdAddr: the first address referred to in [from, to] past `from`.
    const auto& to = model_.references().to();
    const auto next_referred = [&](std::uint64_t from, std::uint64_t last) -> std::optional<std::uint64_t> {
      for (auto it = to.upper_bound(addr(from)); it != to.end() && it->first.space == base.space && it->first <= addr(last); ++it) {
        if (!it->second.empty()) return it->first.offset - base.offset;
      }
      return std::nullopt;
    };
    // deleteFromMin(off): everything up to it gone, the next run started when this one is.
    const auto drop_to = [&](std::uint64_t off) {
      while (run < runs.size() && runs[run].second <= off) {
        ++run;
        if (run < runs.size()) at = runs[run].first;
      }
      if (run < runs.size() && at <= off) at = off + 1;
    };
    std::vector<std::uint8_t> buffer;
    constexpr std::uint64_t kBuf = 64;
    constexpr std::uint64_t kSane = 1024 * 1024;  // MAX_SANE_STRING_LENGTH
    // findNext aligns its start once: after a run it throws away (too short or too long), the
    // next is taken where it is, in the next range too (the iterator runs over them all).
    bool& aligned = encoded_aligned_[name];
    // At least one string a slice, so a step always gets on.
    for (bool first = true; run < runs.size(); first = false) {
      if (!first && std::chrono::steady_clock::now() >= until) return false;
      // forceAlignment.
      if (!aligned) {
        while (run < runs.size() && (base.offset + at) % align != 0) drop_to(at);
        aligned = true;
      }
      if (run >= runs.size()) break;
      // consumeNullTerms: NULs skipped, to a character's start.
      if (byte_at(at) == std::uint8_t{0}) {
        while (run < runs.size()) {
          const std::optional<std::uint64_t> got = bytes_at(at, std::min(kBuf, runs[run].second - at + 1), buffer);
          if (!got) break;
          std::uint64_t non_null = 0;
          for (; non_null < *got; ++non_null) {
            if (buffer[static_cast<std::size_t>(non_null)] != 0) {
              non_null -= non_null % char_size;
              break;
            }
          }
          if (non_null > 0) drop_to(at + non_null - 1);
          if (non_null < *got) break;
        }
      }
      if (run >= runs.size()) break;
      // findEndOfString: a NUL character, else just before the next address referred to, else
      // the run's end.
      const std::uint64_t start = at;
      std::uint64_t max = runs[run].second, from = start;
      std::optional<std::uint64_t> eos;
      while (!eos) {
        const std::optional<std::uint64_t> referred = query_.break_on_ref ? next_referred(from, max) : std::nullopt;
        if (referred) max = *referred;
        const std::optional<std::uint64_t> got = bytes_at(from, std::min(kBuf, max - from + 1), buffer);
        if (!got) break;
        for (std::uint64_t i = 0; i + char_size <= *got; i += char_size) {
          if (std::all_of(buffer.begin() + static_cast<std::ptrdiff_t>(i), buffer.begin() + static_cast<std::ptrdiff_t>(i + char_size), [](std::uint8_t x) { return x == 0; })) {
            eos = from + i + char_size - 1;
            break;
          }
        }
        if (eos) break;
        if (referred) {
          eos = *referred - 1;
          break;
        }
        from += *got;
        if (from > max) break;
      }
      const std::uint64_t end = eos.value_or(max);
      drop_to(end);
      const std::uint64_t n = end - start + 1;
      if (end < start || n < char_size || n > kSane) continue;
      aligned = false;  // returned: the next findNext aligns again
      // The string's value (FIXED_LEN: trailing NULs trimmed), and the row's filters.
      std::vector<std::uint8_t> bytes(static_cast<std::size_t>(n));
      if (!detail::read_memory(p, addr(start), bytes)) continue;
      // StringDataInstance.getStringValue: whole characters, a byte-order mark's order, NULs at
      // the end trimmed.
      auto rendered = program::render_string_bytes(bytes, name, "FIXED_LEN", big_);
      if (!rendered || !rendered->value) continue;
      std::u32string value = std::move(*rendered->value);
      // Geryon's: what String Search finds is its, not a charset's too.
      if (query_.ascii && std::ranges::all_of(value, [](char32_t c) { return c < 0x80; })) continue;
      if (!passes(value)) continue;
      found_.push_back({start, n, name,
                        eos.has_value() && bytes.size() >= char_size &&
                            std::all_of(bytes.end() - static_cast<std::ptrdiff_t>(char_size), bytes.end(), [](std::uint8_t x) { return x == 0; }),
                        std::move(value), addr(start)});
    }
    return true;
  }

  /// EncodedStringsRow.matches, counting what each filter leaves out.
  bool passes(const std::u32string& value) {
    EncodedStats& st = stats_;
    ++st.total;
    // String.length: UTF-16 units.
    const auto units = static_cast<std::int64_t>(value.size() + static_cast<std::size_t>(std::ranges::count_if(value, [](char32_t c) { return c > 0xffff; })));
    if (query_.min_length > 0 && units < query_.min_length) {
      ++st.length;
      return false;
    }
    const StringInfo info = string_info(value);
    if (query_.exclude_codec_errors && info.codec_error) {
      ++st.codec_errors;
      return false;
    }
    if (query_.exclude_control && info.control) {
      ++st.control;
      return false;
    }
    for (const std::string& script : info.scripts) ++st.scripts[script];
    if (!query_.required_script.empty() && std::ranges::find(info.scripts, query_.required_script) == info.scripts.end()) {
      ++st.required_script;
      return false;
    }
    // The allowed scripts: Latin and Common their own, every other at once; INHERITED, UNKNOWN
    // and the required one aside.
    bool latin = false, common = false, other = false;
    for (const std::string& script : info.scripts) {
      if (script == "INHERITED" || script == "UNKNOWN" || script == query_.required_script) continue;
      if (script == "LATIN") latin = true;
      else if (script == "COMMON") common = true;
      else other = true;
    }
    if (other && !query_.allow_other) {
      ++st.other_scripts;
      return false;
    }
    if (latin && !query_.allow_latin) {
      ++st.latin;
      return false;
    }
    if (common && !query_.allow_common) {
      ++st.common;
      return false;
    }
    if (query_.require_valid && query_.valid && !query_.valid->valid(value)) {
      ++st.invalid;
      return false;
    }
    return true;
  }

  /// A found string's status, independently of the others (Ghidra's one cursor misses overlaps
  /// when its matchers report out of address order).
  StringStatus status(Address start, std::uint64_t length, std::uint64_t width) {
    const Address end{start.space, start.offset + length - 1};
    if (const std::optional<Address> unit = model_.containing(start); unit && model_.is_instruction(*unit)) return StringStatus::Conflict;
    const auto stringy = [&](Address a) {
      const std::optional<std::string> type = model_.data_type_at(a);
      return type && (type->find("string") != std::string::npos || type->find("unicode") != std::string::npos || type->find("char[") != std::string::npos ||
                      type->find("String") != std::string::npos || type->find("Unicode") != std::string::npos);
    };
    const auto undefined = [&](Address a) {
      const std::optional<std::string> type = model_.data_type_at(a);
      return !type || type->starts_with("undefined");
    };
    if (const program::DefinedData* d = model_.defined_data_containing(start)) {
      if (stringy(d->address)) {
        const auto l = static_cast<std::uint64_t>(d->length);
        if (d->address == start && (l == length || l + width == length || l == length + width)) return StringStatus::Defined;
        return StringStatus::Partial;
      }
      if (!undefined(d->address)) return StringStatus::Conflict;
    }
    // A defined string starting inside it.
    const auto& defined = model_.defined_data();
    for (auto it = defined.upper_bound(start); it != defined.end() && it->first <= end; ++it) {
      if (stringy(it->first)) return StringStatus::Partial;
    }
    return StringStatus::Undefined;
  }

  bool emit() {
    const auto where = [&](const Found& f) { return f.at ? f.at->offset : range_first_.offset + f.start; };
    std::ranges::sort(found_, [&](const Found& a, const Found& b) { return where(a) != where(b) ? where(a) < where(b) : a.length > b.length; });
    for (const Found& f : found_) {
      const Address at = f.at ? *f.at : Address{range_first_.space, range_first_.offset + f.start};
      const bool wide = f.type == "unicode" || f.type == "PascalUnicode";
      const std::uint64_t width = wide || f.type.starts_with("UTF-16") ? 2 : f.type == "unicode32" || f.type.starts_with("UTF-32") ? 4 : 1;
      // A Pascal string's characters follow its length.
      const std::uint64_t field = f.type == "PascalString255" ? 1 : f.type == "PascalString" || f.type == "PascalUnicode" ? 2 : 0;
      const StringStatus st = status(at, f.length, width);
      const bool wanted = (st == StringStatus::Defined && query_.defined) || (st == StringStatus::Undefined && query_.undefined) ||
                          (st == StringStatus::Partial && query_.partial) || (st == StringStatus::Conflict && query_.conflicts);
      if (!wanted) continue;
      std::vector<std::uint8_t> bytes(static_cast<std::size_t>(f.length - field - (f.terminated ? width : 0)));
      (void)detail::read_memory(model_.program(), Address{at.space, at.offset + field}, bytes);
      const std::string charset = f.type == "string" || (field != 0 && !wide) ? "US-ASCII"
                                  : wide                                    ? (big_ ? "UTF-16BE" : "UTF-16LE")
                                  : f.type == "unicode32"                   ? (big_ ? "UTF-32BE" : "UTF-32LE")
                                                                            : detail::with_endian(f.type, big_);
      std::string text;
      if (f.value) {
        for (const char32_t c : *f.value) detail::append_utf8(text, c);
      } else {
        text = detail::decode(charset, bytes);
      }
      const std::u32string chars = f.value ? *f.value : detail::code_points(text);
      // CombinedStringSearcher.passesLengthFilter: the string's own characters, Pascal ones too.
      if (field != 0 && static_cast<std::int64_t>(chars.size()) < query_.min_length) continue;
      std::optional<bool> word;
      if (query_.words) word = query_.words->is_word(chars);
      if (query_.words_only && word != true) continue;
      if (results_.matches.size() >= max_) {
        results_.more = true;
        return false;
      }
      Match m;
      m.address = at;
      m.length = f.length;
      m.field = f.type;
      m.text = std::move(text);
      m.value = static_cast<std::int64_t>(st);
      m.word = word;
      results_.matches.push_back(std::move(m));
    }
    found_.clear();
    return true;
  }

  listing::ListingModel& model_;
  StringQuery query_;
  std::vector<AddressSet::Range> ranges_;
  std::size_t max_;
  bool big_ = false;
  std::size_t range_ = 0;
  bool range_started_ = false;
  Address range_first_;
  std::uint64_t offset_ = 0;
  std::optional<std::pair<std::uint64_t, std::uint64_t>> window_;  ///< MemoryBufferImpl's, from the range's start
  std::map<std::string, bool> encoded_aligned_;  ///< each charset's UndefinedStringIterator state
  bool range_ended_ = false;                     ///< String Search's matchers done with the range
  std::size_t enc_charset_ = 0;                  ///< the charset being scanned in the range
  bool enc_started_ = false;
  std::vector<std::pair<std::uint64_t, std::uint64_t>> enc_runs_;  ///< its undefined runs
  std::size_t enc_run_ = 0;
  std::uint64_t enc_at_ = 0;
  std::vector<Matcher> matchers_;
  std::vector<Found> found_;
  std::vector<std::uint8_t> buf_;
  double total_ = 0, done_ = 0;

 public:
  EncodedStats stats_;
};

}  // namespace

StringInfo string_info(std::u32string_view text) {
  StringInfo info;
  std::set<std::string_view> scripts;
  for (const char32_t cp : text) {
    if (cp > 0x10ffff) continue;  // Character.UnicodeScript.of throws; the code point is ignored
    const std::string_view script = java_char::unicode_script(cp);
    if (script == "UNKNOWN") {
      info.codec_error = true;
    } else {
      scripts.insert(script);
    }
    if (cp == 0xfffd) info.codec_error = true;
    if ((cp < 32 && cp != '\n' && cp != '\t' && cp != '\r') || !java_char::is_defined(cp)) info.control = true;
  }
  for (const std::string_view script : scripts) info.scripts.emplace_back(script);
  return info;
}

const EncodedStats* encoded_stats(const Search& search) {
  const auto* s = dynamic_cast<const StringSearch*>(&search);
  return s != nullptr ? &s->stats_ : nullptr;
}

Result<std::unique_ptr<Search>> find_strings(listing::ListingModel& model, const StringQuery& query, const Scope& scope, std::size_t max) {
  if (query.min_length < 2) return fail(Errc::InvalidArgument, "A string has 2 characters or more");
  if (query.alignment < 1) return fail(Errc::InvalidArgument, "The alignment is 1 or more");
  if (!query.ascii && query.charsets.empty()) return fail(Errc::InvalidArgument, "Choose ASCII, a charset or both");
  for (const std::string& c : query.charsets) {
    if (!detail::known_charset(detail::with_endian(c, false))) return fail(Errc::InvalidArgument, "no charset named " + c);
  }
  return std::make_unique<StringSearch>(model, query, memory_in(model.program(), scope), max);
}

}  // namespace geryon::search
