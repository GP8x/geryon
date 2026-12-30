#include "geryon/search/assembly.hh"

#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <thread>

#include "geryon/asm/assembler.hh"
#include "geryon/asm/grammar.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "memory.hh"

namespace geryon::search {

using program::Address;
using program::AddressSet;

namespace {

constexpr std::uint64_t kChunk = 4 << 20;
/// Bytes read past a chunk, so the lines' encodings starting in it can run on.
constexpr std::uint64_t kOverlap = 4096;

/// An encoding with the context it needs.
struct Encoded {
  LineEncoding line;
  assembler::PatternBlock context;
};

std::string trimmed(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
  return std::string(s);
}

/// The lines to assemble: blank ones left out. Fails on none, or a gap line.
Result<std::vector<std::string>> lines_of(const AssemblyQuery& query) {
  std::vector<std::string> out;
  for (const std::string& l : query.lines) {
    std::string t = trimmed(l);
    if (t.empty()) continue;
    if (t == "..." || t == "\xE2\x80\xA6") return fail(Errc::InvalidArgument, "\"...\" works in instruction text searches only: assembly lines run on one after another");
    out.push_back(std::move(t));
  }
  if (out.empty()) return fail(Errc::InvalidArgument, "Type an instruction to look for, with `Q1` where any operand goes");
  if (out.size() > 64) return fail(Errc::InvalidArgument, "At most 64 lines");
  return out;
}

/// Each line's encodings under the wildcard assembler, at `at`.
Result<std::vector<std::vector<Encoded>>> encode(const assembler::Assembler& a, const assembler::NumericSymbols& symbols, const std::vector<std::string>& lines,
                                                 Address at, const std::atomic<bool>* stop, std::atomic<int>* progress) {
  std::vector<std::vector<Encoded>> out;
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (progress != nullptr) progress->store(static_cast<int>(i));
    const std::string which = lines.size() == 1 ? std::string("The line") : "Line " + std::to_string(i + 1);
    auto resolved = a.resolve_wild(at.offset, lines[i], std::nullopt, symbols, stop);
    if (!resolved) {
      const assembler::Failure& f = resolved.error();
      if (f.kind == "Canceled") return fail(Errc::Canceled, "Stopped");
      if (f.kind == "AssemblySyntaxException") {
        return fail(Errc::Parse, which + " doesn't assemble: " + (f.errors.empty() ? f.message : f.errors.front()) +
                                     (f.errors.size() > 1 ? " (and " + std::to_string(f.errors.size() - 1) + " more ways it doesn't)" : ""));
      }
      return fail(Errc::Unsupported, which + " can't be assembled: " + (f.message.empty() ? f.kind : f.message));
    }
    std::vector<Encoded> encodings;
    for (assembler::WildEncoding& w : assembler::wild_encodings(*resolved)) {
      if (w.value.empty()) continue;
      Encoded e;
      e.line.pattern.value = std::move(w.value);
      e.line.pattern.mask = std::move(w.mask);
      e.line.choices = std::move(w.choices);
      e.context = std::move(w.context);
      encodings.push_back(std::move(e));
    }
    if (encodings.empty()) {
      std::string why;
      for (const assembler::Res& r : *resolved) {
        if (r->is_error()) {
          why = r->error;
          break;
        }
      }
      return fail(Errc::Unsupported, which + " has no encoding" + (why.empty() ? std::string() : ": " + why));
    }
    out.push_back(std::move(encodings));
  }
  return out;
}

assembler::NumericSymbols symbols_of(const assembler::Assembler& a, const listing::ListingModel& model) {
  auto equates = model.program().equates();
  return assembler::NumericSymbols::from_program(a.language(), model.symbols(), equates ? *equates : std::vector<program::Equate>{});
}

/// A line's encodings by their first byte: those that can start with it.
struct LineIndex {
  std::vector<Encoded> encodings;
  std::array<std::vector<std::uint32_t>, 256> by_first{};
  std::size_t longest = 0;

  explicit LineIndex(std::vector<Encoded> all) : encodings(std::move(all)) {
    for (std::uint32_t i = 0; i < encodings.size(); ++i) {
      const BytePattern& p = encodings[i].line.pattern;
      longest = std::max(longest, p.value.size());
      const std::uint8_t m = p.mask[0], v = p.value[0];
      if (m == 0xff) {
        by_first[v].push_back(i);
        continue;
      }
      for (int b = 0; b < 256; ++b) {
        if ((static_cast<std::uint8_t>(b) & m) == v) by_first[static_cast<std::size_t>(b)].push_back(i);
      }
    }
  }
};

class AssemblySearch final : public Search {
 public:
  AssemblySearch(listing::ListingModel& model, std::vector<std::string> lines, Address at, bool code_only, const AddressSet& set, std::size_t max)
      : model_(model), lines_(std::move(lines)), at_(at), code_only_(code_only), ranges_(set.ranges()), max_(max), shared_(std::make_shared<Shared>()) {
    for (const AddressSet::Range& r : ranges_) total_ += r.last.offset - r.first.offset + 1;
  }

  ~AssemblySearch() override { shared_->stop = true; }  // the thread, if any, gives up and goes

  bool step(std::chrono::milliseconds budget) override {
    if (index_.empty()) return assemble();
    return scan(budget);
  }

  [[nodiscard]] std::string activity() const override {
    if (!index_.empty()) return {};
    if (!assembler_) return "Preparing the wildcard assembler for " + model_.program().language().id + "…";
    const int line = shared_->line.load() + 1;
    return lines_.size() == 1 ? std::string("Assembling…") : "Assembling line " + std::to_string(line) + " of " + std::to_string(lines_.size()) + "…";
  }

 private:
  struct Shared {
    std::atomic<bool> stop{false}, done{false};
    std::atomic<int> line{0};
    std::mutex mutex;
    std::optional<Result<std::vector<std::vector<Encoded>>>> result;
  };

  /// Waits for the assembler, then has the lines assembled on a thread; true while that goes on.
  bool assemble() {
    if (!assembler_) {
      const auto built = assembler::Assembler::try_for_language(model_.program().language(), true);
      if (!built) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));  // the panel steps again at once
        return true;
      }
      if (!*built) {
        results_.problem = built->error().message;
        return false;
      }
      assembler_ = **built;
      // The program's labels and equates, read here, between edits; the thread has its own.
      auto symbols = std::make_shared<assembler::NumericSymbols>(symbols_of(*assembler_, model_));
      std::thread([shared = shared_, a = assembler_, symbols, lines = lines_, at = at_] {
        auto got = encode(*a, *symbols, lines, at, &shared->stop, &shared->line);
        std::scoped_lock lock(shared->mutex);
        shared->result = std::move(got);
        shared->done = true;
      }).detach();
      return true;
    }
    if (!shared_->done) {
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
      return true;
    }
    std::scoped_lock lock(shared_->mutex);
    Result<std::vector<std::vector<Encoded>>>& got = *shared_->result;
    if (!got) {
      results_.problem = got.error().message;
      return false;
    }
    std::size_t length = 0;
    for (std::vector<Encoded>& line : *got) {
      index_.emplace_back(std::move(line));
      length += index_.back().longest;
    }
    if (length > kOverlap) {
      results_.problem = "The lines' encodings run to more than " + std::to_string(kOverlap) + " bytes";
      index_.clear();
      return false;
    }
    return !ranges_.empty();
  }

  bool scan(std::chrono::milliseconds budget) {
    const auto until = std::chrono::steady_clock::now() + budget;
    while (range_ < ranges_.size()) {
      const AddressSet::Range& r = ranges_[range_];
      const std::uint64_t length = r.last.offset - r.first.offset + 1;
      const std::uint64_t count = std::min(kChunk, length - offset_);
      const std::uint64_t post = std::min(kOverlap, length - offset_ - count);
      buf_.resize(static_cast<std::size_t>(count + post));
      const Address base{r.first.space, r.first.offset + offset_};
      if (!detail::read_memory(model_.program(), base, buf_)) {
        results_.problem = "couldn't read memory at " + base.str();
        return false;
      }
      for (std::size_t i = 0; i < count; ++i) {
        path_.clear();
        if (!match_from(0, i, base)) continue;
        if (results_.matches.size() >= max_) {
          results_.more = true;
          percent_ = 100;
          return false;
        }
        results_.matches.push_back(match_at(i, base));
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

  /// Whether the lines from `line` match at buf_[pos], the first way found kept in path_.
  bool match_from(std::size_t line, std::size_t pos, Address base) {
    if (line == index_.size()) return true;
    if (pos >= buf_.size()) return false;
    const LineIndex& index = index_[line];
    for (const std::uint32_t k : index.by_first[buf_[pos]]) {
      const Encoded& e = index.encodings[k];
      const std::vector<std::uint8_t>& value = e.line.pattern.value;
      const std::vector<std::uint8_t>& mask = e.line.pattern.mask;
      const std::size_t n = value.size();
      if (pos + n > buf_.size()) continue;
      bool same = true;
      for (std::size_t j = 1; j < n && same; ++j) same = (buf_[pos + j] & mask[j]) == value[j];
      if (!same) continue;
      const Address a{base.space, base.offset + pos};
      if (code_only_ && !model_.is_instruction(a)) continue;
      if (!context_agrees(e, a)) continue;
      path_.push_back(&e);
      if (match_from(line + 1, pos + n, base)) return true;
      path_.pop_back();
    }
    return false;
  }

  /// The program's context at `a` and the encoding's agree where both say.
  bool context_agrees(const Encoded& e, Address a) const {
    if (e.context.mask().empty()) return true;
    const std::optional<assembler::PatternBlock> here = assembler::program_context(*assembler_, model_.program(), model_.register_context(), a.offset, a.space);
    return !here || e.context.combine(*here).has_value();
  }

  Match match_at(std::size_t pos, Address base) {
    Match m;
    m.address = Address{base.space, base.offset + pos};
    std::size_t n = 0;
    std::vector<Address> starts;
    for (const Encoded* e : path_) {
      starts.push_back(Address{base.space, base.offset + pos + n});
      n += e->line.pattern.value.size();
    }
    m.length = n;
    m.bytes.assign(buf_.begin() + static_cast<std::ptrdiff_t>(pos), buf_.begin() + static_cast<std::ptrdiff_t>(pos + n));
    const bool disassembled = std::ranges::all_of(starts, [&](Address a) { return model_.is_instruction(a); });
    for (std::size_t i = 0; i < path_.size(); ++i) {
      if (i != 0) m.text += "; ";
      m.text += disassembled ? model_.code_unit_text(starts[i]) : with_choices(lines_[i], path_[i]->line.choices);
    }
    return m;
  }

  listing::ListingModel& model_;
  std::vector<std::string> lines_;
  Address at_;
  bool code_only_;
  std::vector<AddressSet::Range> ranges_;
  std::size_t max_;
  std::shared_ptr<Shared> shared_;
  std::shared_ptr<const assembler::Assembler> assembler_;
  std::vector<LineIndex> index_;
  std::vector<const Encoded*> path_;
  std::vector<std::uint8_t> buf_;
  std::size_t range_ = 0;
  std::uint64_t offset_ = 0, done_ = 0, total_ = 0;
};

}  // namespace

std::string with_choices(std::string_view line, const std::vector<std::pair<std::string, std::string>>& choices) {
  std::string out;
  std::size_t i = 0;
  while (i < line.size()) {
    const std::size_t open = line.find('`', i);
    const std::size_t close = open == std::string_view::npos ? std::string_view::npos : line.find('`', open + 1);
    if (close == std::string_view::npos) {
      out += line.substr(i);
      break;
    }
    out += line.substr(i, open - i);
    std::string_view spec = line.substr(open + 1, close - open - 1);
    if (!spec.empty() && spec.front() == '!') spec.remove_prefix(1);
    const std::string_view name = spec.substr(0, spec.find_first_of("[/"));
    const auto chosen = std::ranges::find_if(choices, [&](const auto& c) { return c.first == name; });
    if (chosen == choices.end()) {
      out += line.substr(open, close - open + 1);
    } else {
      // A number as hex, as assembly mostly has them.
      const std::string& v = chosen->second;
      const bool number = !v.empty() && (std::isdigit(static_cast<unsigned char>(v.front())) != 0 || (v.front() == '-' && v.size() > 1));
      if (number) {
        const long long n = std::stoll(v);
        char hex[32];
        std::snprintf(hex, sizeof hex, n < 0 ? "-0x%llx" : "0x%llx", static_cast<unsigned long long>(n < 0 ? -n : n));
        out += hex;
      } else {
        out += v;
      }
    }
    i = close + 1;
  }
  return out;
}

Result<std::vector<std::vector<LineEncoding>>> assemble_lines(const listing::ListingModel& model, const AssemblyQuery& query, const std::atomic<bool>* stop) {
  auto lines = lines_of(query);
  if (!lines) return std::unexpected(lines.error());
  auto built = assembler::Assembler::for_language(model.program().language(), true);
  if (!built) return std::unexpected(built.error());
  const assembler::NumericSymbols symbols = symbols_of(**built, model);
  const Address at = query.at.value_or(Address{model.program().addresses().default_space(), 0});
  auto got = encode(**built, symbols, *lines, at, stop, nullptr);
  if (!got) return std::unexpected(got.error());
  std::vector<std::vector<LineEncoding>> out;
  for (std::vector<Encoded>& line : *got) {
    std::vector<LineEncoding>& o = out.emplace_back();
    for (Encoded& e : line) {
      // One each by bytes and mask: the contexts they're for aren't told here.
      const auto same = [&](const LineEncoding& x) { return x.pattern.value == e.line.pattern.value && x.pattern.mask == e.line.pattern.mask; };
      if (std::ranges::none_of(o, same)) o.push_back(std::move(e.line));
    }
  }
  return out;
}

Result<std::unique_ptr<Search>> find_assembly(listing::ListingModel& model, const AssemblyQuery& query, const Scope& scope, std::size_t max) {
  auto lines = lines_of(query);
  if (!lines) return std::unexpected(lines.error());
  const AddressSet set = memory_in(model.program(), scope);
  const Address at = query.at ? *query.at : set.empty() ? Address{model.program().addresses().default_space(), 0} : set.first();
  return std::make_unique<AssemblySearch>(model, std::move(*lines), at, query.code_only, set, max);
}

}  // namespace geryon::search
