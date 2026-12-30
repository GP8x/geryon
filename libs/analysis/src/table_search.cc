#include "geryon/analysis/table_search.hh"

#include <chrono>

#include "analyzers/address_table.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis {

using program::Address;
using program::AddressSet;

namespace {

/// Ghidra's Data (Hex/Ascii) column: the first target's pointer-sized bytes as hex, and as an
/// ASCII string to its first NUL.
std::string data_text(const listing::ListingModel& model, Address at, int size) {
  const std::vector<std::uint8_t> bytes = model.bytes(at, size);
  std::string hex, ascii;
  for (int i = 0; i < size; ++i) {
    if (!hex.empty()) hex += ' ';
    const std::uint8_t b = static_cast<std::size_t>(i) < bytes.size() ? bytes[static_cast<std::size_t>(i)] : 0;
    static constexpr char kHex[] = "0123456789abcdef";
    hex += kHex[b >> 4];
    hex += kHex[b & 15];
  }
  for (std::uint8_t b : bytes) {
    if (b == 0) break;
    ascii += static_cast<char>(b);
  }
  if (bytes.size() < static_cast<std::size_t>(size)) return hex + " (null)";
  return hex + " (" + ascii + ")";
}

class TableSearch final : public search::Search {
 public:
  TableSearch(listing::ListingModel& model, TableQuery query, const AddressSet& set, std::size_t max)
      : model_(model), query_(query), ranges_(set.ranges()), max_(max) {
    if (!ranges_.empty()) cursor_ = ranges_.front().first.offset;
    for (const AddressSet::Range& r : ranges_) total_ += static_cast<double>(r.last.offset - r.first.offset) + 1;
  }

  bool step(std::chrono::milliseconds budget) override {
    const auto until = std::chrono::steady_clock::now() + budget;
    const auto align = static_cast<std::uint64_t>(query_.alignment);
    int tried = 0;
    while (range_ < ranges_.size()) {
      const AddressSet::Range& r = ranges_[range_];
      if (cursor_ % align != 0) cursor_ += align - cursor_ % align;
      if (cursor_ > r.last.offset || cursor_ < r.first.offset) {
        done_ += static_cast<double>(r.last.offset - r.first.offset) + 1;
        if (++range_ < ranges_.size()) cursor_ = ranges_[range_].first.offset;
        continue;
      }
      const Address top{r.first.space, cursor_};
      const std::optional<AddressTable> table =
          AddressTable::get_entry(model_, top, false, query_.minimum_length, query_.alignment, query_.skip, 0, query_.shifted, true, {});
      std::uint64_t next = cursor_ + align;
      if (table) {
        if (results_.matches.size() >= max_) {
          results_.more = true;
          percent_ = 100;
          return false;
        }
        const auto stride = static_cast<std::uint64_t>(table->pointer_size() + query_.skip);
        const std::uint64_t bytes = static_cast<std::uint64_t>(table->entries()) * stride + static_cast<std::uint64_t>(table->index_length());
        search::Match m;
        m.address = top;
        m.length = bytes;
        m.value = table->entries();
        m.to = table->elements().front();
        m.text = data_text(model_, table->elements().front(), table->pointer_size());
        results_.matches.push_back(std::move(m));
        if (top.offset + bytes > top.offset) next = top.offset + bytes;  // on past the table, its skips too
      }
      if (next <= cursor_) {  // the end of the space
        cursor_ = r.last.offset + 1;
        if (cursor_ == 0) cursor_ = ~std::uint64_t{0};
      } else {
        cursor_ = next;
      }
      if (++tried % 4096 == 0) {
        percent_ = total_ <= 0 ? 100 : static_cast<int>(std::min(99.0, 100 * (done_ + static_cast<double>(cursor_ - r.first.offset)) / total_));
        if (std::chrono::steady_clock::now() >= until) return true;
      }
    }
    percent_ = 100;
    return false;
  }

 private:
  listing::ListingModel& model_;
  TableQuery query_;
  std::vector<AddressSet::Range> ranges_;
  std::size_t max_;
  std::size_t range_ = 0;
  std::uint64_t cursor_ = 0;
  double total_ = 0, done_ = 0;
};

Result<TableQuery> checked(const listing::ListingModel& model, TableQuery q) {
  if (q.minimum_length < 2) return fail(Errc::InvalidArgument, "A table has 2 entries or more");
  if (q.alignment == 0) q.alignment = default_table_alignment(model);
  if (q.alignment < 1 || q.alignment > 8) return fail(Errc::InvalidArgument, "The alignment is 1 to 8");
  if (q.skip < 0) return fail(Errc::InvalidArgument, "The bytes skipped between entries can't be fewer than none");
  const int bits = model.program().addresses().default_space()->bits;
  if (bits != 24 && bits != 32 && bits != 64) return fail(Errc::Unsupported, "Address tables are searched for in 24-, 32- and 64-bit memory, not " + std::to_string(bits) + "-bit");
  return q;
}

}  // namespace

int default_table_alignment(const listing::ListingModel& model) {
  if (PseudoDisassembler::has_low_bit_mode(model.program())) return 1;
  return std::max(1, model.sleigh().instruction_alignment());
}

Result<std::unique_ptr<search::Search>> find_address_tables(listing::ListingModel& model, const TableQuery& query, const search::Scope& scope, std::size_t max) {
  auto q = checked(model, query);
  if (!q) return std::unexpected(q.error());
  return std::make_unique<TableSearch>(model, *q, search::addresses_in(model.program(), scope), max);
}

Result<MadeTables> make_address_tables(Manager& manager, const std::vector<Address>& tops, const TableQuery& query, int offset, bool auto_label) {
  auto q = checked(manager.model(), query);
  if (!q) return std::unexpected(q.error());
  MadeTables out;
  for (const Address top : tops) {
    const std::optional<AddressTable> table = AddressTable::get_entry(manager, top, false, q->minimum_length, q->alignment, q->skip, 0, q->shifted, true, false);
    if (!table) {
      ++out.gone;  // AutoTableDisassemblerPlugin.makeTables: a top its model hasn't got is skipped
      continue;
    }
    if (offset < 0 || offset >= table->entries()) {
      return fail(Errc::InvalidArgument, "the first entry is 0 to " + std::to_string(table->entries() - 1) + " in the table at " + top.str());
    }
    AddressTable made = *table;
    auto r = made.make_table(manager, offset, made.entries(), true, auto_label);
    if (!r) return std::unexpected(r.error());
    if (*r) {
      ++out.made;
    } else {
      ++out.refused;
    }
  }
  return out;
}

Result<AddressSet> disassemble_address_tables(Manager& manager, const std::vector<Address>& tops, const TableQuery& query, int offset) {
  auto q = checked(manager.model(), query);
  if (!q) return std::unexpected(q.error());
  const bool low_bit = PseudoDisassembler::has_low_bit_mode(manager.program());
  const auto alignment = static_cast<std::uint64_t>(std::max(1, manager.model().sleigh().instruction_alignment()));
  // AutoTableDisassemblerPlugin.disassembleTable: the commands made first, for the undefined,
  // aligned targets as the listing is now, then run in order.
  std::vector<Address> targets;
  for (const Address top : tops) {
    const std::optional<AddressTable> table = AddressTable::get_entry(manager, top, false, q->minimum_length, q->alignment, q->skip, 0, q->shifted, true, false);
    if (!table) continue;  // not in the model: skipped
    for (int i = std::max(0, offset); i < table->entries(); ++i) {
      const Address target = table->elements()[static_cast<std::size_t>(i)];
      const Address start{target.space, low_bit ? target.offset & ~std::uint64_t{1} : target.offset};
      if (start.offset % alignment != 0 || manager.model().defined_unit(start)) continue;
      targets.push_back(target);
    }
  }
  AddressSet done;
  for (const Address target : targets) {
    const Address start{target.space, low_bit ? target.offset & ~std::uint64_t{1} : target.offset};
    AddressSet at;
    at.add(start, start);
    DisassembleCommand command(at, std::nullopt, true);
    command.set_low_bit_mode(low_bit && (target.offset & 1) != 0);
    if (auto r = command.apply(manager); !r) return std::unexpected(r.error());
    done.add(command.disassembled());
  }
  return done;
}

}  // namespace geryon::analysis
