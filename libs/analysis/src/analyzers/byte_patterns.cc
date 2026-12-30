#include "byte_patterns.hh"

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <deque>

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr std::size_t kChunk = 4096;  // ProgramMemorySearcher.BUF_SIZE

/// DittedBitSequence.initFromDittedStringData: hex and binary bytes, `.` for what doesn't matter,
/// `*` for the mark. Gives the mark, if there's one.
std::optional<int> read_ditted(const std::string& text, std::vector<std::uint8_t>& bits, std::vector<std::uint8_t>& mask) {
  std::optional<int> mark;
  enum { Start = -1, Comment = -2, Hex = 0, Binary = 1 } mode = Start;
  std::size_t i = 0;
  const auto digit = [](char c) { return c >= 'a' ? c - 'a' + 10 : c >= 'A' ? c - 'A' + 10 : c - '0'; };
  while (i < text.size()) {
    char c1 = text[i];
    if (mode == Comment && c1 != '\n') {
      ++i;
      continue;
    }
    if (std::isspace(static_cast<unsigned char>(c1)) != 0) {
      mode = Start;
      ++i;
      continue;
    }
    if (c1 == '#') {
      mode = Comment;
      ++i;
      continue;
    }
    if (mode == Start) {
      if (c1 == '0' && i + 1 < text.size() && text[i + 1] == 'x') {
        mode = Hex;
        i += 2;
        continue;
      }
      if (c1 == '*') {
        mark = static_cast<int>(bits.size());
        ++i;
        continue;
      }
      mode = Binary;
    }
    if (mode == Hex) {
      const char c2 = text[i + 1];
      i += 2;
      int value = 0, m = 0xff;
      if (c1 == '.') {
        m ^= 0xf0;
      } else {
        value = digit(c1) << 4;
      }
      if (c2 == '.') {
        m ^= 0x0f;
      } else {
        value |= digit(c2);
      }
      bits.push_back(static_cast<std::uint8_t>(value));
      mask.push_back(static_cast<std::uint8_t>(m));
    } else {
      int value = 0, m = 0;
      for (std::size_t j = 0; j < 8; ++j) {
        const char c = text[i + j];
        value = (value << 1) | (c == '1' ? 1 : 0);
        m = (m << 1) | (c == '.' ? 0 : 1);
      }
      i += 8;
      bits.push_back(static_cast<std::uint8_t>(value));
      mask.push_back(static_cast<std::uint8_t>(m));
    }
  }
  return mark;
}

std::string lower(std::string text) {
  std::ranges::transform(text, text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return text;
}

/// FunctionStartAction.restoreXmlAttributes.
PatternAction read_function_start(const lang::XmlNode& node) {
  PatternAction a;
  a.kind = node.name;
  for (const auto& [name, value] : node.attributes) {
    const std::string key = lower(name);
    if (key == "after") {
      a.after = value;
    } else if (key == "validcode") {
      const std::string text = lower(value);
      if (value == "0" || value == "false") {
        a.valid_min = 0;
      } else if (text == "true" || text == "subroutine") {
        a.valid_min = -1;
      } else if (text == "function") {
        a.valid_function = true;
        a.valid_min = 0;
      } else {
        a.valid_min = std::atoi(value.c_str());
      }
      if (a.valid_max == -1) a.valid_max = a.valid_min;
    } else if (key == "validcodemax") {
      a.valid_max = std::atoi(value.c_str());
      if (a.valid_min == 0) a.valid_min = -1;
    } else if (key == "contiguous") {
      a.contiguous = lower(value) != "false";
    } else if (key == "label") {
      a.label = value;
    } else if (key == "thunk") {
      a.thunk = true;
    } else if (key == "section") {
      a.section = value;
    } else if (key == "noreturn") {
      a.no_return = true;
    }
  }
  return a;
}

/// Pattern.restoreXmlAttributes: post rules and actions.
void read_rules(const lang::XmlNode& parent, std::vector<BytePattern::Align>& rules, std::vector<PatternAction>& actions) {
  for (const lang::XmlNode& child : parent.children) {
    if (child.name == "align") {
      const std::string* mark = child.attr("mark");
      const std::string* bits = child.attr("bits");
      rules.push_back({mark != nullptr ? std::atoi(mark->c_str()) : 0, (1 << (bits != nullptr ? std::atoi(bits->c_str()) : 0)) - 1});
    } else if (child.name == "funcstart" || child.name == "possiblefuncstart") {
      actions.push_back(read_function_start(child));
    } else if (child.name == "codeboundary") {
      PatternAction a;
      a.kind = child.name;
      actions.push_back(std::move(a));
    } else if (child.name == "setcontext") {
      PatternAction a;
      a.kind = child.name;
      if (const std::string* name = child.attr("name")) a.context_register = *name;
      if (const std::string* value = child.attr("value")) a.context_value = std::strtoull(value->c_str(), nullptr, 0);
      actions.push_back(std::move(a));
    }
  }
}

void read_pattern(const lang::XmlNode& node, std::vector<BytePattern>& out) {
  BytePattern p;
  if (const std::string* mark = node.attr("mark")) p.mark = std::atoi(mark->c_str());
  for (const lang::XmlNode& child : node.children) {
    if (child.name != "data") continue;
    if (const auto mark = read_ditted(child.text, p.bits, p.mask)) p.mark = *mark;
    break;
  }
  read_rules(node, p.align, p.actions);
  out.push_back(std::move(p));
}

/// PatternPairSet: each pre-sequence with each post-pattern that have bits enough.
void read_pairs(const lang::XmlNode& node, std::vector<BytePattern>& out) {
  const std::string* total = node.attr("totalbits");
  const std::string* post_bits = node.attr("postbits");
  const int total_bits = total != nullptr ? std::atoi(total->c_str()) : 0;
  const int least_post = post_bits != nullptr ? std::atoi(post_bits->c_str()) : 0;
  std::vector<BytePattern> pre, post;
  for (const lang::XmlNode& child : node.children) {
    if (child.name == "prepatterns") {
      for (const lang::XmlNode& data : child.children) {
        BytePattern p;
        (void)read_ditted(data.text, p.bits, p.mask);
        pre.push_back(std::move(p));
      }
    } else if (child.name == "postpatterns") {
      std::vector<BytePattern::Align> rules;
      std::vector<PatternAction> actions;
      read_rules(child, rules, actions);
      for (const lang::XmlNode& data : child.children) {
        if (data.name != "data") continue;
        BytePattern p;
        (void)read_ditted(data.text, p.bits, p.mask);
        if (p.fixed_bits() < least_post) continue;
        p.align = rules;
        p.actions = actions;
        post.push_back(std::move(p));
      }
    }
  }
  for (const BytePattern& after : post) {
    const int checked = after.fixed_bits();
    for (const BytePattern& before : pre) {
      if (before.fixed_bits() + checked < total_bits) continue;
      BytePattern joined = before;
      joined.bits.insert(joined.bits.end(), after.bits.begin(), after.bits.end());
      joined.mask.insert(joined.mask.end(), after.mask.begin(), after.mask.end());
      joined.mark = static_cast<int>(before.bits.size());
      joined.align = after.align;
      joined.actions = after.actions;
      out.push_back(std::move(joined));
    }
  }
}

}  // namespace

int BytePattern::fixed_bits() const {
  int n = 0;
  for (const std::uint8_t b : mask) n += std::popcount(b);
  return n;
}

bool BytePattern::check_post_rules(std::int64_t offset) const {
  const int off = static_cast<int>(offset);
  return std::ranges::all_of(align, [&](const Align& rule) { return ((off + rule.mark) & rule.mask) == 0; });
}

Result<BytePattern> parse_ditted_bits(const std::string& text) {
  BytePattern pattern;
  const auto mark = read_ditted(text, pattern.bits, pattern.mask);
  if (!mark) return fail(Errc::Parse, "Bad byte pattern: " + text);
  pattern.mark = *mark;
  return pattern;
}

Result<void> read_patterns(const std::filesystem::path& file, std::vector<BytePattern>& out) {
  auto xml = lang::read_xml(file);
  if (!xml) return std::unexpected(xml.error());
  for (const lang::XmlNode& child : xml->children) {
    if (child.name == "patternpairs") {
      read_pairs(child, out);
    } else if (child.name == "pattern") {
      read_pattern(child, out);
    }
  }
  return {};
}

PatternSearcher::PatternSearcher(std::vector<BytePattern> patterns) : patterns_(std::move(patterns)) {
  for (std::size_t i = 0; i < patterns_.size(); ++i) {
    patterns_[i].index = static_cast<int>(i);
    longest_ = std::max(longest_, static_cast<int>(patterns_[i].bits.size()));
  }
  // buildStateMachine: states are sets of patterns still alive, level by level.
  struct Pending {
    std::vector<int> active;
    int level = 0;
  };
  std::map<std::pair<int, std::vector<int>>, int> seen;
  std::deque<Pending> todo;
  std::vector<int> all(patterns_.size());
  for (std::size_t i = 0; i < all.size(); ++i) all[i] = static_cast<int>(i);
  todo.push_back({std::move(all), 0});
  states_.emplace_back();
  std::size_t at = 0;
  while (at < todo.size()) {
    const Pending& p = todo[at];
    State state;
    state.next.fill(-1);
    for (const int i : p.active) {
      if (static_cast<int>(patterns_[static_cast<std::size_t>(i)].bits.size()) == p.level) state.completed.push_back(i);
    }
    if (state.completed.size() != p.active.size()) {
      for (int value = 0; value < 256; ++value) {
        std::vector<int> matched;
        for (const int i : p.active) {
          const BytePattern& pattern = patterns_[static_cast<std::size_t>(i)];
          const auto pos = static_cast<std::size_t>(p.level);
          if (pos < pattern.bits.size() && static_cast<std::uint8_t>(value & pattern.mask[pos]) == pattern.bits[pos]) matched.push_back(i);
        }
        if (matched.empty()) continue;
        const auto [found, added] = seen.try_emplace({p.level + 1, matched}, static_cast<int>(todo.size()));
        if (added) {
          todo.push_back({std::move(matched), p.level + 1});
          states_.emplace_back();
        }
        state.next[static_cast<std::size_t>(value)] = found->second;
      }
    }
    states_[at] = std::move(state);
    ++at;
  }
}

void PatternSearcher::search(const program::Program& program, const AddressSet& set, const std::function<bool(const BytePattern&, Address)>& match) const {
  std::vector<const program::MemoryBlock*> blocks;
  for (const program::MemoryBlock& b : program.blocks()) blocks.push_back(&b);
  std::ranges::sort(blocks, {}, [](const program::MemoryBlock* b) { return b->start; });
  for (const program::MemoryBlock* block : blocks) {
    if (!block->initialized()) continue;
    AddressSet whole;
    whole.add(block->start, block->end());
    for (const AddressSet::Range& range : set.intersection(whole).ranges()) search_range(program, *block, range, match);
  }
}

void PatternSearcher::search_range(const program::Program& program, const program::MemoryBlock& block, const AddressSet::Range& range,
                                   const std::function<bool(const BytePattern&, Address)>& match) const {
  // What comes before and after within the block, for patterns that look behind or run on.
  const std::uint64_t longest = static_cast<std::uint64_t>(longest_);
  const std::uint64_t first = range.first.offset - block.start.offset;
  const std::uint64_t pre = std::min(first, longest);
  const std::uint64_t last = range.last.offset - block.start.offset;
  const std::uint64_t post = std::min(block.length - 1 - last, longest);
  std::vector<std::byte> bytes(pre + (last - first + 1) + post);
  if (!program.read_block(block, first - pre, bytes)) return;
  const auto at_index = [&](std::int64_t i) { return static_cast<std::uint8_t>(bytes[static_cast<std::size_t>(i)]); };
  const auto base = static_cast<std::int64_t>(pre);
  const auto length = static_cast<std::int64_t>(last - first + 1);
  const auto total = static_cast<std::int64_t>(bytes.size());
  // Buffer by buffer: a pattern is looked for from before a buffer on, and belongs where its mark is.
  for (std::int64_t main = 0; main < length; main += static_cast<std::int64_t>(kChunk)) {
    const std::int64_t main_end = std::min(length, main + static_cast<std::int64_t>(kChunk));
    const std::int64_t begin = std::max<std::int64_t>(-base, main - longest_);
    const std::int64_t end = std::min(total - base, main_end + longest_);
    for (std::int64_t start = begin; start < main_end; ++start) {
      int state = 0;
      for (std::int64_t j = start; j < end; ++j) {
        state = states_[static_cast<std::size_t>(state)].next[at_index(base + j)];
        if (state < 0) break;
        for (const int i : states_[static_cast<std::size_t>(state)].completed) {
          const BytePattern& p = patterns_[static_cast<std::size_t>(i)];
          const std::int64_t actual = start + p.mark;
          if (actual < main || actual >= main_end) continue;
          if (!match(p, Address{range.first.space, range.first.offset + static_cast<std::uint64_t>(actual)})) return;
        }
      }
    }
  }
}

}  // namespace geryon::analysis
