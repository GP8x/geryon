#include <algorithm>
#include <array>
#include <cmath>
#include <fstream>
#include <map>
#include <string>
#include <vector>

#include "analyzers.hh"
#include "geryon/analysis/decision_tree.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/search/string_model.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

constexpr int kAbsoluteMinimum = 4;  // the first length with a threshold below zero

/// Sequence.
struct Sequence {
  std::int64_t start = 0, end = 0;
  const char* type = "string";
  bool terminated = false;
  int width = 1;
};

/// MultiByteCharMatcher and MinLengthCharSequenceMatcher: runs of ASCII of one width, from one
/// offset. Each byte comes in from the start of a range.
class CharMatcher {
 public:
  CharMatcher(int minimum, int width, bool big_endian, int alignment, int offset)
      : minimum_(minimum), width_(width), big_endian_(big_endian), alignment_(std::max(alignment / width, 1)), offset_(offset) {}

  void reset() {
    current_ = -1;
    index_ = -1;
    in_sequence_ = false;
    found_ = false;
  }

  [[nodiscard]] bool add(std::uint8_t b) {
    if (width_ == 1) return add_char(b);
    ++index_;
    if (index_ < offset_) return false;
    const int at = static_cast<int>((index_ - offset_) % width_);
    bytes_[static_cast<std::size_t>(at)] = b;
    if (at < width_ - 1) return false;
    std::uint32_t c = 0;
    for (int i = 0; i < width_; ++i) c |= std::uint32_t{bytes_[static_cast<std::size_t>(i)]} << ((big_endian_ ? width_ - 1 - i : i) * 8);
    const std::int32_t value = width_ == 2 ? static_cast<std::int16_t>(c) : static_cast<std::int32_t>(c);
    return add_char(value);
  }

  [[nodiscard]] bool end_sequence() {
    found_ = false;
    return check(start_, current_, false);
  }

  [[nodiscard]] Sequence sequence() const {
    if (width_ == 1) return {start_, last_end_, "string", terminated_, 1};
    return {start_ * width_ + offset_, last_end_ * width_ + width_ - 1 + offset_, width_ == 2 ? "unicode" : "unicode32", terminated_, width_};
  }

 private:
  [[nodiscard]] bool add_char(std::int32_t c) {
    found_ = false;
    ++current_;
    if ((c >= ' ' && c <= '~') || c == 0x0d || c == 0x0a || c == 0x09) {
      if (!in_sequence_ && current_ % alignment_ == 0) {
        start_ = current_;
        in_sequence_ = true;
      }
    } else if (c == 0) {
      return check(start_, current_, true);
    } else {
      return check(start_, current_ - 1, false);
    }
    return false;
  }

  [[nodiscard]] bool check(std::int64_t start, std::int64_t end, bool terminated) {
    if (!in_sequence_) return false;
    in_sequence_ = false;
    std::int64_t length = end - start + 1;
    if (terminated) --length;  // the terminator's no part of the length that counts
    if (length >= minimum_) {
      found_ = true;
      last_end_ = end;
      terminated_ = terminated;
    }
    return found_;
  }

  int minimum_, width_;
  bool big_endian_;
  std::int64_t alignment_, offset_;
  std::int64_t index_ = -1, current_ = -1, start_ = -1, last_end_ = -1;
  bool in_sequence_ = false, found_ = false, terminated_ = false;
  std::array<std::uint8_t, 4> bytes_{};
};

/// DataUtilities.isUndefinedRange.
bool is_undefined_range(listing::ListingModel& model, Address start, Address end) {
  const program::MemoryBlock* block = model.program().block_at(start);
  if (block == nullptr || model.program().block_at(end) != block || start > end) return false;
  const auto undefined = [&](const listing::ListingModel::DefinedUnit& unit) {
    if (unit.instruction) return false;
    const program::DefinedData* data = model.defined_data_containing(unit.first);
    return data == nullptr || program::is_undefined_type(model.types(), data->type);
  };
  if (const auto here = model.defined_unit(start); here && !undefined(*here)) return false;
  return std::ranges::all_of(model.defined_units(start, end), undefined);
}

class AsciiStrings final : public Analyzer {
 public:
  AsciiStrings() : Analyzer("ASCII Strings", "This analyzer searches for valid ASCII strings and automatically creates them in the binary.", AnalyzerType::Byte) {
    set_default_enabled(true);
    set_one_time();
    set_priority(priority::kDataTypePropagation + 5);
    std::vector<std::string> lengths;
    for (int i = 4; i <= 25; ++i) lengths.push_back("LEN_" + std::to_string(i));
    add_option({"Model File", std::string("StringModel.sng"), "Any model files for this analyzer should be located in the Ghidra/Features/Base/data/stringngrams directory and end in \".sng\".", {}});
    add_option({"Minimum String Length", std::string("LEN_5"), "The smallest number of characters in a string to be considered a valid string. (Smaller numbers will give more false positives). String length must be 4 or greater.", lengths, "ghidra.app.plugin.core.string.StringsAnalyzer$MinStringLen"});
    add_option({"Require Null Termination for String", true, "If set to true, requires all strings to end in null.", {}});
    add_option({"String Start Alignment", std::string("ALIGN_1"), "Specifies an alignment requirement for the start of the string. An alignment of 1 means the string can start at any address.  An alignment of 2 means the string must start on an even address and so on.  Only allowed values are 1,2, and 4.", {"ALIGN_1", "ALIGN_2", "ALIGN_4"}, "ghidra.app.plugin.core.string.StringsAnalyzer$Alignment"});
    add_option({"String end alignment", std::int64_t{4}, "Specifies an alignment requirement for the end of the string. An alignment of 1 means the string can end at any address. Alignments greater than 1 require that (a) the 'require null termination' option be enabled, and (b) if the null-terminated string does not end at an aligned boundary, that there exist enough trailing '0' bytes following the string to allow alignment. If neither (a) nor (b) apply, end alignment is not enforced.", {}});
    add_option({"Force Model Reload", false, "When checked, forces reload of model files every time the analyzer is run. When unchecked, model files will only be reloaded when Ghidra is restarted or when model file option name is changed.", {}});
    add_option({"Create Strings Containing References", true, "If checked, allows a string that contains, but does not start with, one or more references to be created.", {}});
    add_option({"Create Strings Containing Existing Strings", true, "If checked, allows a string to be created even if it contains existing strings (existing strings will be cleared). The string will be created only if existing strings (a) are wholly contained within the potential string, (b) do not share the same starting address as the potential string, (c) share the same ending address as the potential string, and (d) are the same datatype as the potential string.", {}});
    add_option({"Search Only in Accessible Memory Blocks", true, "If checked, this analyzer only searches in memory blocks that have at least one of the Read (R), Write (W), or Execute (X) permissions set to true. Enabling this option ensures that strings are not created in areas such as overlays or debug sections.", {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program& program) const override { return !program.blocks().empty(); }

  void options_changed(const program::Program&) override {
    minimum_ = std::atoi(option_text("Minimum String Length").c_str() + 4);
    start_alignment_ = std::atoi(option_text("String Start Alignment").c_str() + 6);
    end_alignment_ = static_cast<int>(std::max<std::int64_t>(option_int("String end alignment"), 1));
    require_null_ = option_bool("Require Null Termination for String");
    allow_references_ = option_bool("Create Strings Containing References");
    allow_strings_ = option_bool("Create Strings Containing Existing Strings");
    model_file_ = option_text("Model File");
    if (!model_file_.ends_with(".sng")) model_file_ += ".sng";
  }

  Result<bool> added(Manager& manager, const AddressSet& set) override {
    if (!model_ || loaded_ != model_file_ || option_bool("Force Model Reload")) {
      auto loaded = search::StringModel::load(find_data_file(module_data_dirs(manager.install()), std::filesystem::path("stringngrams") / model_file_));
      if (!loaded) return std::unexpected(loaded.error());
      model_ = std::move(*loaded);
      loaded_ = model_file_;
    }
    const program::Program& p = manager.program();
    const bool accessible = option_bool("Search Only in Accessible Memory Blocks");
    // getLoadedAndInitializedAddressSet: a mapped block's view of initialized memory too.
    const AddressSet initialized = p.loaded_and_initialized();
    AddressSet reachable;
    for (const program::MemoryBlock& b : p.blocks()) {
      if (!b.start.space->is_loaded()) continue;
      if ((b.flags & (program::MemoryBlock::Read | program::MemoryBlock::Write | program::MemoryBlock::Execute)) != 0) reachable.add(b.start, b.end());
    }
    AddressSet search = initialized.intersection(set);
    if (accessible) search = search.intersection(reachable);
    const int wide = manager.model().types().organization().wchar_size;
    std::vector<CharMatcher> matchers;
    matchers.emplace_back(minimum_, 1, p.big_endian(), start_alignment_, 0);
    if (wide == 2) {
      matchers.emplace_back(minimum_, 2, p.big_endian(), start_alignment_, 0);
      if (start_alignment_ == 1) matchers.emplace_back(minimum_, 2, p.big_endian(), start_alignment_, 1);
    } else if (wide == 4) {
      matchers.emplace_back(minimum_, 4, p.big_endian(), start_alignment_, 0);
      if (start_alignment_ <= 2) matchers.emplace_back(minimum_, 4, p.big_endian(), start_alignment_, 2);
      if (start_alignment_ == 1) {
        matchers.emplace_back(minimum_, 4, p.big_endian(), start_alignment_, 1);
        matchers.emplace_back(minimum_, 4, p.big_endian(), start_alignment_, 3);
      }
    }
    for (const AddressSet::Range& range : search.ranges()) {
      if (auto r = search_range(manager, range, matchers); !r) return std::unexpected(r.error());
      if (manager.monitor().canceled()) return false;
    }
    return true;
  }

 private:
  Result<void> search_range(Manager& manager, AddressSet::Range range, std::vector<CharMatcher>& matchers) {
    constexpr std::uint64_t kWindow = 1 << 20;
    listing::ListingModel& model = manager.model();
    for (CharMatcher& m : matchers) m.reset();
    if (const auto off = range.first.offset % static_cast<std::uint64_t>(start_alignment_); off != 0) range.first.offset += static_cast<std::uint64_t>(start_alignment_) - off;
    if (range.first > range.last) return {};
    const std::uint64_t length = range.last.offset - range.first.offset + 1;
    for (std::uint64_t done = 0; done < length; done += kWindow) {
      if (manager.monitor().canceled()) return {};
      const std::uint64_t wanted = std::min(kWindow, length - done);
      std::vector<std::uint8_t> bytes = model.bytes(Address{range.first.space, range.first.offset + done}, static_cast<int>(wanted));
      bytes.resize(wanted, 0xff);
      for (const std::uint8_t b : bytes) {
        for (CharMatcher& m : matchers) {
          if (m.add(b)) {
            if (auto r = process(manager, range.first, m.sequence()); !r) return r;
          }
        }
      }
    }
    for (CharMatcher& m : matchers) {
      if (m.end_sequence()) {
        if (auto r = process(manager, range.first, m.sequence()); !r) return r;
      }
    }
    return {};
  }

  /// StringSearcher.processSequence and createStringIfValid.
  Result<void> process(Manager& manager, Address base, const Sequence& sequence) {
    if (require_null_ && !sequence.terminated) return {};
    listing::ListingModel& model = manager.model();
    const Address start{base.space, base.offset + static_cast<std::uint64_t>(sequence.start)};
    int length = static_cast<int>(sequence.end - sequence.start + 1);
    const Address end{base.space, start.offset + static_cast<std::uint64_t>(length) - 1};
    // Characters are ASCII here, whatever their width.
    const std::vector<std::uint8_t> bytes = model.bytes(start, length);
    std::string text;
    const bool big_endian = manager.program().big_endian();
    for (int i = 0; i + sequence.width <= static_cast<int>(bytes.size()); i += sequence.width) {
      const std::uint8_t c = bytes[static_cast<std::size_t>(big_endian ? i + sequence.width - 1 : i)];
      if (c == 0) break;
      text.push_back(static_cast<char>(c));
    }
    const std::vector<int> codes = model_->codes(std::u32string(text.begin(), text.end()));
    if (static_cast<int>(codes.size()) < kAbsoluteMinimum || !model_->accepts(codes)) return {};
    if (!is_undefined_range(model, start, end)) {
      if (!allow_strings_) return {};
      // A single string with a common end can be taken in.
      const program::DefinedData* last = model.defined_data_containing(end);
      if (last == nullptr || last->address <= start || model.types().display_name(last->type) != sequence.type) return {};
      if (!is_undefined_range(model, start, Address{start.space, last->address.offset - 1})) return {};
    }
    if (!allow_references_ && has_offcut(model, start, end)) return {};
    if (require_null_ && end_alignment_ > 1) length += pad_length(model, end);
    const Address last{start.space, start.offset + static_cast<std::uint64_t>(length) - 1};
    if (!model.defined_units(start, last).empty() || model.defined_unit(start)) {
      auto cleared = manager.step("Clear Data", [&]() -> Result<void> { return manager.editor().clear_code_units(start, last, false, model); });
      if (!cleared) return cleared;
    }
    auto type = manager.editor().builtin_type(sequence.type);
    if (!type) return std::unexpected(type.error());
    return manager.step("Create String", [&]() -> Result<void> { return manager.editor().create_data(start, *type, model, false, length); });
  }

  /// getStringPadLength and getValidPadLength.
  [[nodiscard]] int pad_length(listing::ListingModel& model, Address end) const {
    if (end.offset == end.space->max_offset()) return 0;
    const Address next{end.space, end.offset + 1};
    const auto mod = static_cast<int>(next.offset % static_cast<std::uint64_t>(end_alignment_));
    if (mod == 0) return 0;
    const int needed = end_alignment_ - mod;
    const std::vector<std::uint8_t> bytes = model.bytes(next, needed);
    if (static_cast<int>(bytes.size()) == needed && std::ranges::any_of(bytes, [](std::uint8_t b) { return b != 0; })) return 0;
    for (int i = 0; i < needed; ++i) {
      const Address a{end.space, end.offset + 1 + static_cast<std::uint64_t>(i)};
      if (model.program().block_at(a) == nullptr || model.defined_unit(a)) return 0;
    }
    return needed;
  }

  [[nodiscard]] static bool has_offcut(listing::ListingModel& model, Address start, Address end) {
    const auto& to = model.references().to();
    const auto next = to.upper_bound(start);
    return next != to.end() && next->first <= end;
  }

  int minimum_ = 5, start_alignment_ = 1, end_alignment_ = 4;
  bool require_null_ = true, allow_references_ = true, allow_strings_ = true;
  std::string model_file_ = "StringModel.sng", loaded_;
  std::optional<search::StringModel> model_;
};

}  // namespace

void add_string_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<AsciiStrings>()); }

}  // namespace geryon::analysis
