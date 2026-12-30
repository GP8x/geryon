#include "geryon/search/instructions.hh"

#include <chrono>
#include <deque>
#include <functional>

#include "geryon/lang/sleigh.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "text_match.hh"

namespace geryon::search {

using program::Address;
using program::AddressSet;

namespace {

bool is_gap(std::string_view line) {
  while (!line.empty() && (line.front() == ' ' || line.front() == '\t')) line.remove_prefix(1);
  while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.remove_suffix(1);
  return line == "..." || line == "\xE2\x80\xA6";  // "…"
}

class SequenceSearch final : public Search {
 public:
  struct Line {
    bool gap = false;
    std::optional<detail::Regex> regex;
  };
  SequenceSearch(listing::ListingModel& model, std::vector<Line> lines, int gap, const AddressSet& set, std::size_t max)
      : model_(model), lines_(std::move(lines)), gap_(gap), set_(set), max_(max) {
    for (const Line& l : lines_) window_size_ += l.gap ? static_cast<std::size_t>(gap_) : 1;
    if (!set_.empty()) next_ = first_instruction(set_.first());
  }

  bool step(std::chrono::milliseconds budget) override {
    const auto until = std::chrono::steady_clock::now() + budget;
    int tried = 0;
    while (true) {
      fill();
      if (window_.empty()) break;
      std::size_t end = 0;
      if (matches(0, 0, end)) {
        if (results_.matches.size() >= max_) {
          results_.more = true;
          percent_ = 100;
          return false;
        }
        Match m;
        m.address = window_.front().address;
        const Unit& last = window_[end - 1];
        m.length = last.address.offset + static_cast<std::uint64_t>(last.length) - m.address.offset;
        for (std::size_t i = 0; i < end; ++i) m.text += (i == 0 ? "" : "; ") + window_[i].text;
        results_.matches.push_back(std::move(m));
      }
      window_.pop_front();
      if (++tried % 256 == 0) {
        if (!window_.empty() && !set_.empty()) {
          const double span = static_cast<double>(set_.last().offset - set_.first().offset) + 1;
          percent_ = static_cast<int>(std::min(99.0, 100 * static_cast<double>(window_.front().address.offset - set_.first().offset) / span));
        }
        if (std::chrono::steady_clock::now() >= until) return true;
      }
    }
    percent_ = 100;
    return false;
  }

 private:
  struct Unit {
    Address address;
    int length = 1;
    std::string text;
  };

  std::optional<Address> first_instruction(Address from) const {
    return model_.is_instruction(from) ? std::optional<Address>(from) : model_.next_instruction(from);
  }

  /// The instructions the lines may need, from the window's first on: the scope's, in address order.
  void fill() {
    while (window_.size() < window_size_ && next_) {
      const Address a = *next_;
      next_ = model_.next_instruction(a);
      // On to the scope's next range.
      while (next_ && !set_.contains(*next_)) {
        bool moved = false;
        for (const AddressSet::Range& r : set_.ranges()) {
          if (r.first > *next_) {
            next_ = first_instruction(r.first);
            moved = true;
            break;
          }
        }
        if (!moved) next_.reset();
      }
      if (!set_.contains(a)) continue;
      window_.push_back({a, model_.instruction_length(a), model_.code_unit_text(a)});
    }
  }

  /// Whether the lines from `line` match the window's units from `unit`; `end` the unit after the
  /// last matched.
  bool matches(std::size_t line, std::size_t unit, std::size_t& end) const {
    if (line == lines_.size()) {
      end = unit;
      return true;
    }
    const Line& l = lines_[line];
    if (l.gap) {
      for (int skip = 0; skip <= gap_; ++skip) {
        if (unit + static_cast<std::size_t>(skip) > window_.size()) break;
        if (matches(line + 1, unit + static_cast<std::size_t>(skip), end)) return true;
      }
      return false;
    }
    if (unit >= window_.size() || !l.regex->find(window_[unit].text, 0)) return false;
    return matches(line + 1, unit + 1, end);
  }

  listing::ListingModel& model_;
  std::vector<Line> lines_;
  int gap_;
  AddressSet set_;
  std::size_t max_;
  std::size_t window_size_ = 0;
  std::deque<Unit> window_;
  std::optional<Address> next_;
};

}  // namespace

Result<std::unique_ptr<Search>> find_sequence(listing::ListingModel& model, const SequenceQuery& query, const Scope& scope, std::size_t max) {
  std::vector<SequenceSearch::Line> lines;
  bool any = false;
  for (const std::string& text : query.lines) {
    if (text.find_first_not_of(" \t") == std::string::npos) continue;
    SequenceSearch::Line line;
    if (is_gap(text)) {
      if (lines.empty()) continue;  // nothing comes before the first instruction
      line.gap = true;
    } else {
      auto re = detail::compile_text(text, query.match, query.case_sensitive, false, true);
      if (!re) return std::unexpected(Error{re.error().code, "line " + std::to_string(lines.size() + 1) + ": " + re.error().message});
      line.regex = std::move(*re);
      any = true;
    }
    lines.push_back(std::move(line));
  }
  while (!lines.empty() && lines.back().gap) lines.pop_back();
  if (!any) return fail(Errc::InvalidArgument, "Enter an instruction a line, \"...\" for some in between");
  if (query.gap < 1) return fail(Errc::InvalidArgument, "\"...\" lets 1 or more instructions in between");
  return std::make_unique<SequenceSearch>(model, std::move(lines), query.gap, addresses_in(model.program(), scope), max);
}

Result<InstructionPattern> instruction_pattern(listing::ListingModel& model, Address first, Address last, bool instructions_only, std::size_t max_bytes) {
  if (first.space != last.space || last < first) return fail(Errc::InvalidArgument, "Select one range of code");
  program::InstructionReader& reader = model.instruction_reader();
  const auto& from = model.references().from();
  InstructionPattern out;
  std::size_t bytes = 0;
  Address a = first;
  while (a <= last) {
    const Address end = model.unit_end(a);
    const std::optional<Address> unit = model.containing(a);
    const auto after = [&] { return end.offset == ~std::uint64_t{0} ? std::optional<Address>{} : std::optional<Address>(Address{a.space, end.offset + 1}); };
    if (unit && *unit < a) {  // what starts before the selection isn't in it
      const std::optional<Address> next = after();
      if (!next) break;
      a = *next;
      continue;
    }
    PatternRow row;
    row.address = a;
    if (model.is_instruction(a)) {
      const auto stored = reader.all().find(a);
      if (stored == reader.all().end()) return fail(Errc::Internal, "no instruction at " + a.str());
      auto masks = reader.masks(stored->second);
      if (!masks) return fail(Errc::Parse, "the instruction at " + a.str() + " doesn't parse: " + masks.error().message);
      auto in = reader.view(stored->second);
      if (!in) return std::unexpected(in.error());
      const program::Instruction& instruction = **in;
      row.instruction = true;
      row.text = instruction.mnemonic;
      row.mask = masks->instruction;
      row.bytes = model.bytes(a, static_cast<int>(row.mask.size()));
      if (row.bytes.size() != row.mask.size()) return fail(Errc::Io, "memory at " + a.str() + " can't be read");
      const auto refs = from.find(a);
      for (std::size_t i = 0; i < masks->operands.size(); ++i) {
        PatternRow::Operand op;
        op.mask = masks->operands[i];
        if (i < instruction.operands.size()) op.text = instruction.default_operand(i);
        // getOperandType, as Function ID reads it: SCALAR for a constant handle, ADDRESS for a
        // memory one or where the primary reference is to the stack, an external or memory.
        const bool dynamic = i < instruction.op_dynamic.size() && instruction.op_dynamic[i];
        op.scalar = !dynamic && i < instruction.op_scalar.size() && instruction.op_scalar[i].has_value();
        op.address = !dynamic && i < instruction.op_address.size() && instruction.op_address[i].has_value();
        if (!op.address && refs != from.end()) {
          for (const program::Reference& r : refs->second) {
            if (!r.primary || r.op != static_cast<int>(i) || r.to.space == nullptr) continue;
            const program::AddressSpace& space = *r.to.space;
            op.address = space.is_stack() || space.type == program::SpaceType::External || space.is_memory();
            break;
          }
        }
        row.operands.push_back(std::move(op));
      }
    } else if (!instructions_only) {
      const int length = static_cast<int>(end.offset - a.offset + 1);
      row.bytes = model.bytes(a, length);
      if (row.bytes.size() != static_cast<std::size_t>(length)) return fail(Errc::Io, "memory at " + a.str() + " can't be read");
      row.mask.assign(row.bytes.size(), 0xff);
      row.text = model.defined_data_containing(a) != nullptr ? model.code_unit_text(a) : "??";
    }
    if (!row.mask.empty()) {
      bytes += row.mask.size();
      if (bytes > max_bytes) return fail(Errc::InvalidArgument, "Select " + std::to_string(max_bytes) + " bytes of code or fewer");
      out.rows.push_back(std::move(row));
    }
    const std::optional<Address> next = after();
    if (!next) break;
    a = *next;
  }
  if (out.rows.empty()) return fail(Errc::InvalidArgument, instructions_only ? "There are no instructions in the selection" : "There's nothing in the selection");
  return out;
}

void mask(InstructionPattern& pattern, PatternMask what) {
  for (PatternRow& row : pattern.rows) {
    if (!row.instruction) {
      if (what == PatternMask::Data) row.masked = true;
      continue;
    }
    for (PatternRow::Operand& op : row.operands) {
      if (what == PatternMask::Operands || (what == PatternMask::Scalars && op.scalar) || (what == PatternMask::Addresses && op.address)) op.masked = true;
    }
  }
}

void unmask_all(InstructionPattern& pattern) {
  for (PatternRow& row : pattern.rows) {
    row.masked = false;
    for (PatternRow::Operand& op : row.operands) op.masked = false;
  }
}

BytePattern combined(const InstructionPattern& pattern) {
  BytePattern out;
  for (const PatternRow& row : pattern.rows) {
    std::vector<std::uint8_t> mask(row.mask.size(), 0);
    if (!row.masked) mask = row.mask;
    for (const PatternRow::Operand& op : row.operands) {
      if (op.masked) continue;
      for (std::size_t i = 0; i < mask.size() && i < op.mask.size(); ++i) mask[i] |= op.mask[i];
    }
    for (std::size_t i = 0; i < mask.size(); ++i) {
      out.value.push_back(row.bytes[i] & mask[i]);
      out.mask.push_back(mask[i]);
    }
  }
  return out;
}

std::string ghidra_binary(const BytePattern& pattern) {
  std::string out;
  for (std::size_t i = 0; i < pattern.value.size(); ++i) {
    for (int bit = 7; bit >= 0; --bit) {
      if (((pattern.value[i] >> bit) & 1) != 0) {
        out += '1';
      } else {
        out += ((pattern.mask[i] >> bit) & 1) != 0 ? '0' : '.';
      }
    }
  }
  return out;
}

namespace {

std::string nibbles(const BytePattern& pattern, char wild, bool upper) {
  static constexpr char kLower[] = "0123456789abcdef", kUpper[] = "0123456789ABCDEF";
  const char* digits = upper ? kUpper : kLower;
  std::string out;
  for (std::size_t i = 0; i < pattern.value.size(); ++i) {
    const std::uint8_t v = pattern.value[i], m = pattern.mask[i];
    out += (m & 0xF0) == 0xF0 ? digits[v >> 4] : wild;
    out += (m & 0x0F) == 0x0F ? digits[v & 0x0F] : wild;
    out += ' ';
  }
  return out;
}

}  // namespace

std::string ghidra_hex(const BytePattern& pattern) { return nibbles(pattern, '.', false); }

std::string yara_string(const BytePattern& pattern) { return nibbles(pattern, '?', true); }

std::string yara_rule(const BytePattern& pattern, std::string_view name) {
  return "\n\nrule " + std::string(name) + "\n{\n\tstrings:\n\t\t$STR1 = { " + nibbles(pattern, '?', false) + " }\n\n\tcondition:\n\t\t$STR1\n}\n";
}

}  // namespace geryon::search
