// NeLoader: a Windows 3.x or OS/2 1.x New Executable. Each segment loads at its own selector
// from 0x1000, padded with zeros to its minimum allocation; the resources follow, then an
// EXTERNAL block of thunks to what the module references import; the entry table names the
// exports, and the segments' relocation chains are followed and fixed up.

#include <algorithm>
#include <cstdio>
#include <map>

#include "geryon/formats/ne/ne.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/program/symbols.hh"
#include "items.hh"
#include "registry.hh"

namespace geryon::loaders {

namespace {

using changeset::Value;
namespace ne = formats::ne;

constexpr std::string_view kName = "New Executable (NE)";
constexpr int kSegmentStart = 0x1000;
constexpr std::string_view kTab = "    ";  // NeLoader.TAB

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}
/// NumericUtilities.toPaddedHexString of a byte, a short and an int.
std::string hex2(std::int8_t v) {
  char buf[8];
  std::snprintf(buf, sizeof buf, "%02x", static_cast<unsigned>(static_cast<std::uint8_t>(v)));
  return buf;
}
std::string hex4(std::int16_t v) {
  char buf[8];
  std::snprintf(buf, sizeof buf, "%04x", static_cast<unsigned>(static_cast<std::uint16_t>(v)));
  return buf;
}
std::string hex8(std::int32_t v) {
  char buf[12];
  std::snprintf(buf, sizeof buf, "%08x", static_cast<unsigned>(v));
  return buf;
}

/// A SegmentedAddress: its flat offset and the segment it was made with.
struct SegAddr {
  std::uint64_t flat = 0;
  std::uint32_t segment = 0;
};

/// What a load fails with where Java throws a RuntimeException out of load().
struct LoadFailure {
  std::string message;
};

class Builder {
 public:
  Builder(const ne::NewExecutable& exe, const ByteProvider& provider, ProgramSink& sink, const Language& language, const compat::Profile& profile,
          MessageLog& log)
      : exe_(exe), wh_(*exe.windows()), provider_(provider), sink_(sink), space_(language.default_space()), profile_(profile), log_(log) {
    entries_.push_back(std::nullopt);  // initVars: ordinals start at 1
  }

  void load() {
    segment_table();
    if (regions_.empty()) return;  // "Empty memory for" the program: Msg.error only
    resource_table();
    module_reference_table();
    entry_table();
    names(wh_.non_resident_names);
    names(wh_.resident_names);
    relocations();
    information_block();
    // processProperties: a library module is relocatable.
    apply("option_set", {{"list", Value::text("Program Information")},
                         {"name", Value::text("Relocatable")},
                         {"type", Value::text("boolean")},
                         {"value", Value::text((wh_.info.ne_flags_app & ne::InformationBlock::kAppLibraryModule) != 0 ? "true" : "false")}});
  }

 private:
  /// A stretch of memory and what's in it: file bytes, zeros, or nothing (uninitialized).
  struct Region {
    std::uint64_t start = 0, length = 0;
    enum class Kind { File, Zero, None } kind = Kind::None;
    std::int64_t file_offset = 0;
  };

  [[nodiscard]] std::string at(std::uint64_t flat) const { return space_.name + ":" + hex(flat); }
  [[nodiscard]] std::uint64_t flat(std::uint32_t segment, std::uint64_t offset) const { return program::segmented_flat(space_, segment, offset); }
  [[nodiscard]] SegAddr seg_addr(std::uint32_t segment, std::uint64_t offset) const {
    if (segment > 0xffff) throw LoadFailure{"ghidra.program.model.address.AddressOutOfBoundsException: Segment is too large."};
    if (offset > 0xffff) throw LoadFailure{"ghidra.program.model.address.AddressOutOfBoundsException: Offset is too large."};
    return {flat(segment, offset), segment};
  }
  /// SegmentedAddress.toString.
  [[nodiscard]] std::string shown(const SegAddr& a) const { return program::ghidra_address_string(program::Address{&space_, a.flat}, a.segment); }
  /// segments[index]: an index out of the table is Java's ArrayIndexOutOfBoundsException.
  [[nodiscard]] const ne::Segment& segment(int index) const {
    if (index < 0 || static_cast<std::size_t>(index) >= wh_.segments.size()) {
      throw LoadFailure{"java.lang.ArrayIndexOutOfBoundsException: Index " + std::to_string(index) + " out of bounds for length " +
                        std::to_string(wh_.segments.size())};
    }
    return wh_.segments[static_cast<std::size_t>(index)];
  }

  Result<Value> try_apply(std::string op, Value::Object fields) { return sink_.apply(detail::item(std::move(op), std::move(fields))); }
  void apply(std::string op, Value::Object fields) { (void)sink_.apply(detail::item(std::move(op), std::move(fields))); }
  void must(std::string op, Value::Object fields) {
    if (auto r = try_apply(std::move(op), std::move(fields)); !r) throw LoadFailure{r.error().message};
  }
  void comment(std::uint64_t address, const char* kind, std::string text) {
    apply("comment", {{"address", Value::text(at(address))}, {"kind", Value::text(kind)}, {"text", Value::text(std::move(text))}});
  }

  [[nodiscard]] std::uint64_t max_address() const {
    std::uint64_t m = 0;
    for (const Region& r : regions_) m = std::max(m, r.start + r.length - 1);
    return m;
  }
  [[nodiscard]] const Region* region_at(std::uint64_t a) const {
    for (const Region& r : regions_) {
      if (r.start <= a && a - r.start < r.length) return &r;
    }
    return nullptr;
  }
  /// What memory holds there now; nothing where it's uninitialized or not memory.
  [[nodiscard]] std::optional<std::uint8_t> byte_at(std::uint64_t a) const {
    const Region* r = region_at(a);
    if (r == nullptr || r->kind == Region::Kind::None) return std::nullopt;
    if (auto p = patched_.find(a); p != patched_.end()) return p->second;
    if (r->kind == Region::Kind::Zero) return 0;
    return std::to_integer<std::uint8_t>(provider_.bytes()[static_cast<std::size_t>(r->file_offset + static_cast<std::int64_t>(a - r->start))]);
  }
  [[nodiscard]] std::optional<std::uint32_t> read(std::uint64_t a, int n) const {
    std::uint32_t v = 0;
    for (int i = 0; i < n; ++i) {
      const auto b = byte_at(a + static_cast<std::uint64_t>(i));
      if (!b) return std::nullopt;
      v |= std::uint32_t{*b} << (8 * i);
    }
    return v;
  }
  bool write(std::uint64_t a, std::uint32_t v, int n) {
    Value::Bytes bytes;
    for (int i = 0; i < n; ++i) bytes.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
    if (!try_apply("write_bytes", {{"address", Value::text(at(a))}, {"hex", Value::bytes(bytes)}})) return false;
    for (int i = 0; i < n; ++i) patched_[a + static_cast<std::uint64_t>(i)] = bytes[static_cast<std::size_t>(i)];
    return true;
  }

  void segment_table() {
    const auto& segments = wh_.segments;
    for (std::size_t i = 0; i < segments.size(); ++i) {
      const ne::Segment& s = segments[i];
      const std::string name = (s.is_code() ? "Code" : "Data") + std::to_string(i + 1);
      const SegAddr addr = seg_addr(static_cast<std::uint32_t>(s.segment_id), 0);
      const int flags = detail::kRead | (s.is_data() && !s.read_only() ? detail::kWrite : 0) | (s.is_code() ? detail::kExecute : 0);
      const int length = static_cast<std::uint16_t>(s.length);
      int min_alloc = static_cast<std::uint16_t>(s.min_alloc);
      if (min_alloc == 0) min_alloc = 0x10000;
      std::uint64_t end = 0;
      if (length > 0) {
        must("block_from_file", {{"name", Value::text(name)},
                                 {"address", Value::text(at(addr.flat))},
                                 {"file_bytes", Value::integer(0)},
                                 {"offset", Value::integer(s.offset_aligned)},
                                 {"length", Value::integer(length)},
                                 {"flags", Value::integer(flags)},
                                 {"comment", Value::text("")},
                                 {"source", Value::text("")},
                                 {"segment", Value::integer(addr.segment)}});
        regions_.push_back({addr.flat, static_cast<std::uint64_t>(length), Region::Kind::File, s.offset_aligned});
        end = addr.flat + static_cast<std::uint64_t>(length) - 1;
        if (length < min_alloc) {
          // Padded out with real zeros, things rely on them: a block of them, joined on.
          const std::uint64_t pad = addr.flat + static_cast<std::uint64_t>(length);
          must("block_from_runs", {{"name", Value::text(name)},
                                   {"address", Value::text(at(pad))},
                                   {"length", Value::integer(min_alloc - length)},
                                   {"fill", Value::integer(0)},
                                   {"flags", Value::integer(flags)},
                                   {"comment", Value::text("")},
                                   {"source", Value::text("")},
                                   {"segment", Value::integer(program::segment_within(space_, pad, addr.segment))}});
          must("block_join_at", {{"address", Value::text(at(addr.flat))}, {"other", Value::text(at(pad))}});
          regions_.push_back({pad, static_cast<std::uint64_t>(min_alloc - length), Region::Kind::Zero, 0});
          end = addr.flat + static_cast<std::uint64_t>(min_alloc) - 1;
        }
      } else {
        auto made = try_apply("block_uninitialized", {{"name", Value::text(name)},
                                                      {"address", Value::text(at(addr.flat))},
                                                      {"length", Value::integer(min_alloc)},
                                                      {"flags", Value::integer(flags)},
                                                      {"comment", Value::text("")},
                                                      {"source", Value::text("")},
                                                      {"segment", Value::integer(addr.segment)}});
        // A block that wasn't made is a NullPointerException further on.
        if (!made || made->as_text() == nullptr) throw LoadFailure{"java.lang.NullPointerException"};
        regions_.push_back({addr.flat, static_cast<std::uint64_t>(min_alloc), Region::Kind::None, 0});
        end = addr.flat + static_cast<std::uint64_t>(min_alloc) - 1;
      }
      block_ends_[addr.flat] = end;
      if (s.is_32bit()) {
        for (const char* r : {"opsize", "addrsize"}) {
          apply("register_value", {{"address", Value::text(at(addr.flat))}, {"end", Value::text(at(end))}, {"register", Value::text(r)}, {"value", Value::integer(1)}});
        }
      }
      std::string text = "Segment:    " + std::to_string(i + 1) + "\n";
      text += "Offset:     " + hex8(s.offset_aligned) + "\n";
      text += "Length:     " + hex4(s.length) + "\n";
      text += "Min Alloc:  " + hex4(s.min_alloc) + "\n";
      text += "Flags:      " + hex4(s.flagword) + "\n";
      text += std::string(kTab) + (s.is_code() ? "Code" : "Data") + "\n";
      if (s.discardable()) text += std::string(kTab) + "Discardable\n";
      if (s.execute_only()) text += std::string(kTab) + "Execute Only\n";
      if (s.loaded()) text += std::string(kTab) + "Loaded\n";
      if (s.loader_allocated()) text += std::string(kTab) + "LoaderAllocated\n";
      text += std::string(kTab) + (s.moveable() ? "Moveable" : "Fixed") + "\n";
      text += std::string(kTab) + (s.preload() ? "Preload" : "LoadOnCall") + "\n";
      text += std::string(kTab) + (s.pure() ? "Pure (Shareable)" : "Impure (Non-shareable)") + "\n";
      if (s.read_only()) text += std::string(kTab) + "Read Only\n";
      if (s.is_32bit()) text += std::string(kTab) + "Use 32 Bit\n";
      comment(addr.flat, "PRE", std::move(text));
    }
    // setRegisterDS for each code segment's block: the automatic data segment, where there's one.
    const std::int8_t prog = wh_.info.ne_flags_prog;
    const bool data = (prog & ne::InformationBlock::kProgSingleData) != 0 || (prog & ne::InformationBlock::kProgMultipleData) != 0;
    for (const ne::Segment& s : segments) {
      if (!s.is_code()) continue;
      const std::uint64_t start = flat(static_cast<std::uint32_t>(s.segment_id), 0);
      if (!data) continue;  // context.remove of a value never set
      const int ds = segment(wh_.info.ne_autodata - 1).segment_id;
      apply("register_value", {{"address", Value::text(at(start))}, {"end", Value::text(at(block_ends_[start]))}, {"register", Value::text("DS")}, {"value", Value::integer(ds)}});
    }
  }

  void resource_table() {
    if (!wh_.resources) return;
    const ne::ResourceTable& rt = *wh_.resources;
    int id = 0;
    const auto file_size = static_cast<std::int64_t>(provider_.length());
    for (const ne::ResourceType& type : rt.types) {
      for (const ne::Resource& resource : type.resources) {
        const auto segidx = program::next_open_segment(space_, max_address());
        const SegAddr addr = seg_addr(segidx, 0);
        const auto offset = static_cast<std::int64_t>(static_cast<std::uint32_t>(rt.offset_shifted(resource)));
        auto length = static_cast<std::int64_t>(static_cast<std::uint32_t>(rt.length_shifted(resource)));
        const std::int64_t extra = offset + length - file_size;
        if (extra > 0) {
          log_.append("Resource at 0x" + hex(static_cast<std::uint64_t>(offset)) + " exceeds file length by 0x" + hex(static_cast<std::uint64_t>(extra)) +
                      " bytes...truncating");
          length -= extra;
        }
        bool made = false;
        if (length > 0) {
          must("block_from_file", {{"name", Value::text("Rsrc" + std::to_string(id++))},
                                   {"address", Value::text(at(addr.flat))},
                                   {"file_bytes", Value::integer(0)},
                                   {"offset", Value::integer(offset)},
                                   {"length", Value::integer(length)},
                                   {"flags", Value::integer(detail::kRead)},
                                   {"comment", Value::text("")},
                                   {"source", Value::text("")},
                                   {"segment", Value::integer(addr.segment)}});
          regions_.push_back({addr.flat, static_cast<std::uint64_t>(length), Region::Kind::File, offset});
          made = true;
        }
        std::string text = "Resource Type:  " + hex4(type.type_id) + " (" + type.name() + ")\n";
        text += "File Length:    " + hex8(rt.length_shifted(resource)) + "\n";
        text += "File Offset:    " + hex8(rt.offset_shifted(resource)) + "\n";
        text += "Attributes:     " + hex4(resource.flagword) + " (";
        if (resource.moveable()) text += "Moveable";
        if (resource.preload()) text += ",Preload";
        if (resource.pure()) text += ",Pure";
        text += ")\n";
        text += "Resource ID:    " + rt.resource_name(resource) + "\n";
        text += "Handle:         " + hex4(resource.handle) + "\n";
        text += "Usage:          " + hex4(resource.usage) + "\n";
        if (made) comment(addr.flat, "PRE", std::move(text));
        // A string table's strings: each length byte, then its text.
        for (const ne::LengthString& string : resource.strings) {
          const std::uint64_t where = addr.flat + (string.index - static_cast<std::uint64_t>(static_cast<std::uint32_t>(rt.offset_shifted(resource))));
          auto byte = try_apply("create_data", {{"address", Value::text(at(where))}, {"type", Value::text("byte")}});
          auto text_data = byte ? try_apply("create_data", {{"address", Value::text(at(where + 1))},
                                                            {"type", Value::text("string")},
                                                            {"length", Value::integer(static_cast<std::uint8_t>(string.length))}})
                                : byte;
          if (!text_data) {
            log_.append("Error creating data");
            log_.append("ghidra.program.model.util.CodeUnitInsertionException: " + text_data.error().message);
          }
        }
      }
    }
  }

  /// getRelocationModuleName: the module reference table's name of an import.
  [[nodiscard]] std::optional<std::string> module_name(const ne::SegmentRelocation& reloc) const {
    if (!reloc.import_name() && !reloc.import_ordinal()) return std::nullopt;
    const int index = reloc.target_segment - 1;
    if (index < 0 || static_cast<std::size_t>(index) >= wh_.module_names.size()) {
      throw LoadFailure{"java.lang.ArrayIndexOutOfBoundsException: Index " + std::to_string(index) + " out of bounds for length " +
                        std::to_string(wh_.module_names.size())};
    }
    return wh_.module_names[static_cast<std::size_t>(index)].name;
  }

  /// getRelocationProcName: the name, or Ordinal_n; none (Java's null) for an empty name.
  [[nodiscard]] std::optional<std::string> proc_name(const ne::SegmentRelocation& reloc) const {
    if (reloc.import_name()) {
      const ne::LengthString s = exe_.imported_name(reloc.target_offset);
      if (s.length == 0) return std::nullopt;
      return s.name;
    }
    if (reloc.import_ordinal()) return std::string(ne::kOrdinalPrefix) + std::to_string(static_cast<std::uint16_t>(reloc.target_offset));
    return std::nullopt;
  }

  /// CallNameComparator: ordinals by number, the rest as Java's String.compareTo.
  static bool before(const std::optional<std::string>& a, const std::optional<std::string>& b) {
    if (!a || !b) throw LoadFailure{"java.lang.NullPointerException"};
    const std::string_view p = ne::kOrdinalPrefix;
    if (a->starts_with(p) && b->starts_with(p)) {
      const auto number = [&](const std::string& s) {
        const std::string digits = s.substr(p.size());
        try {
          std::size_t used = 0;
          const long long v = std::stoll(digits, &used, 10);
          if (used != digits.size() || v > 0x7fffffffLL || v < -0x80000000LL) throw std::invalid_argument(digits);
          return v;
        } catch (const std::exception&) {
          throw LoadFailure{"java.lang.NumberFormatException: For input string: \"" + digits + "\""};
        }
      };
      return number(*a) < number(*b);
    }
    return *a < *b;
  }

  void module_reference_table() {
    constexpr int kThunkSize = 4;
    const auto& modules = wh_.module_names;
    std::vector<std::vector<std::optional<std::string>>> calls(modules.size());
    std::size_t total = 0;
    for (std::size_t i = 0; i < modules.size(); ++i) {
      std::vector<std::optional<std::string>>& list = calls[i];
      for (const ne::Segment& s : wh_.segments) {
        for (const ne::SegmentRelocation& reloc : s.relocations) {
          if (module_name(reloc) != modules[i].name) continue;
          const auto proc = proc_name(reloc);
          if (std::ranges::find(list, proc) == list.end()) list.push_back(proc);
        }
      }
      std::stable_sort(list.begin(), list.end(), before);
      total += list.size() * kThunkSize;
    }
    if (total == 0) return;
    const auto segment = program::next_open_segment(space_, max_address());
    const SegAddr base = seg_addr(segment, 0);
    // Placeholder addresses only: uninitialized, and marked artificial.
    auto made = try_apply("block_uninitialized", {{"name", Value::text("EXTERNAL")},
                                                  {"address", Value::text(at(base.flat))},
                                                  {"length", Value::integer(static_cast<std::int64_t>(total))},
                                                  {"flags", Value::integer(detail::kRead | detail::kArtificial)},
                                                  {"comment", Value::text("")},
                                                  {"source", Value::text("")},
                                                  {"segment", Value::integer(base.segment)}});
    if (!made || made->as_text() == nullptr) throw LoadFailure{"java.lang.NullPointerException"};
    regions_.push_back({base.flat, total, Region::Kind::None, 0});
    std::uint64_t addr = base.flat;
    for (std::size_t i = 0; i < modules.size(); ++i) {
      for (const std::optional<std::string>& call : calls[i]) {
        // addExtFunction: an InvalidInputException or DuplicateNameException is logged, the
        // address not moved on.
        if (!call) {
          log_.append("Either an external label or address is required\n");
          continue;
        }
        auto location = try_apply("external_function", {{"library", Value::text(modules[i].name)}, {"name", Value::text(*call)}});
        if (!location || location->as_text() == nullptr) {
          log_.append((location ? std::string() : location.error().message) + "\n");
          continue;
        }
        if (auto thunk = try_apply("function_create", {{"entry", Value::text(at(addr))},
                                                       {"last", Value::text(at(addr + kThunkSize - 1))},
                                                       {"thunk_of", *location}});
            !thunk) {
          log_.append(thunk.error().message + "\n");
        } else if (!thunks_.contains({modules[i].name, *call})) {
          // getFunctionThunkAddresses: the first thunk to it, at the address its symbol was made
          // with: the block's segment for the first, then addWrap's default one.
          thunks_[{modules[i].name, *call}] = SegAddr{addr, addr == base.flat ? base.segment : program::default_segment(space_, addr)};
        }
        addr += kThunkSize;
      }
    }
  }

  void entry_table() {
    const ne::InformationBlock& ib = wh_.info;
    const std::int16_t index = ib.entry_point_segment();
    if (index > 0) {
      const SegAddr entry = seg_addr(static_cast<std::uint32_t>(segment(index - 1).segment_id), static_cast<std::uint16_t>(ib.entry_point_offset()));
      apply("entry_point", {{"address", Value::text(at(entry.flat))}});
      if (!try_apply("create_label", {{"address", Value::text(at(entry.flat))}, {"name", Value::text("entry")}})) {
        log_.append("Error creating label at " + shown(entry));
      }
    }
    for (const ne::EntryBundle& bundle : wh_.entries) {
      if (bundle.type == ne::EntryBundle::kUnused) {
        for (int i = 0; i < static_cast<std::uint8_t>(bundle.count); ++i) entries_.push_back(std::nullopt);
        continue;
      }
      for (const ne::EntryPoint& pt : bundle.points) {
        std::uint32_t seg = 0;
        if (bundle.moveable()) {
          const int segment_index = static_cast<std::uint8_t>(pt.segment) - 1;
          if (segment_index < 0 || static_cast<std::size_t>(segment_index) >= wh_.segments.size()) {
            log_.append("Invalid segmentIndex " + std::to_string(segment_index));
            // Its ordinal is still taken: Java's list skips it, and every later name lands one
            // entry early.
            entries_.push_back(std::nullopt);
            continue;
          }
          seg = static_cast<std::uint32_t>(wh_.segments[static_cast<std::size_t>(segment_index)].segment_id);
        } else if (bundle.constant()) {
          log_.append("NE - constant entry point...");
        } else {
          seg = static_cast<std::uint32_t>(segment(bundle.type - 1).segment_id);
        }
        const SegAddr addr = seg_addr(seg, static_cast<std::uint16_t>(pt.offset));
        apply("entry_point", {{"address", Value::text(at(addr.flat))}});
        entries_.push_back(addr);
      }
    }
  }

  /// createSymbols: each name at its ordinal's entry, and Ordinal_n there too.
  void names(const std::vector<ne::LengthString>& table) {
    for (const ne::LengthString& s : table) {
      const int ordinal = static_cast<std::uint16_t>(s.ordinal);
      if (static_cast<std::size_t>(ordinal) >= entries_.size()) continue;
      const std::optional<SegAddr>& addr = entries_[static_cast<std::size_t>(ordinal)];
      if (!addr) continue;
      const std::string name = profile_.replace_invalid_symbol_chars(s.name);
      // An invalid name is Msg.error's, not the log's.
      if (!try_apply("create_label", {{"address", Value::text(at(addr->flat))}, {"name", Value::text(name)}})) continue;
      (void)try_apply("create_label", {{"address", Value::text(at(addr->flat))}, {"name", Value::text(std::string(ne::kOrdinalPrefix) + std::to_string(ordinal))}});
    }
  }

  void relocations() {
    for (const ne::Segment& s : wh_.segments) {
      for (const ne::SegmentRelocation& reloc : s.relocations) {
        const auto segment_id = static_cast<std::uint32_t>(s.segment_id);
        std::uint32_t offset = static_cast<std::uint16_t>(reloc.offset);
        std::optional<SegAddr> target;
        if (reloc.internal_ref()) {
          if (reloc.target_segment == ne::SegmentRelocation::kMoveable) {
            const int index = reloc.target_offset;
            if (index < 0 || static_cast<std::size_t>(index) >= entries_.size()) {
              throw LoadFailure{"java.lang.IndexOutOfBoundsException: Index " + std::to_string(index) + " out of bounds for length " + std::to_string(entries_.size())};
            }
            target = entries_[static_cast<std::size_t>(index)];
          } else {
            target = seg_addr(static_cast<std::uint32_t>(segment(reloc.target_segment - 1).segment_id), static_cast<std::uint16_t>(reloc.target_offset));
          }
        } else if (reloc.import_name() || reloc.import_ordinal()) {
          const auto module = module_name(reloc);
          const auto proc = proc_name(reloc);
          if (module && proc) {
            if (auto it = thunks_.find({*module, *proc}); it != thunks_.end()) target = it->second;
          }
        }
        if (!target) continue;
        const int type = reloc.type;
        if (type < 0 || type >= static_cast<int>(std::size(ne::SegmentRelocation::kTypeLengths))) {
          throw LoadFailure{"java.lang.ArrayIndexOutOfBoundsException: Index " + std::to_string(type) + " out of bounds for length 14"};
        }
        const int length = ne::SegmentRelocation::kTypeLengths[type];
        const std::uint32_t target_segment = target->segment;
        const std::uint64_t target_offset = program::segment_offset(space_, target->flat, target->segment);
        while (true) {
          // The chain: what the fixup's place held is the offset of the next one.
          const SegAddr address = seg_addr(segment_id, offset);
          std::optional<std::int64_t> value = 0;
          switch (type) {
            case ne::SegmentRelocation::kTypeLoByte: {
              const auto v = read(address.flat, 1);
              if (!v || !write(address.flat, static_cast<std::uint32_t>(target_offset), 1)) value.reset();
              else value = *v;
              break;
            }
            case ne::SegmentRelocation::kTypeSegment:
            case ne::SegmentRelocation::kTypeOffset: {
              const auto v = read(address.flat, 2);
              const auto put = type == ne::SegmentRelocation::kTypeSegment ? target_segment : static_cast<std::uint32_t>(target_offset);
              if (!v || !write(address.flat, put, 2)) value.reset();
              else value = *v;
              break;
            }
            case ne::SegmentRelocation::kTypeFarAddr: {
              const auto v = read(address.flat, 4);
              if (!v) {
                value.reset();
                break;
              }
              const auto old = static_cast<std::int32_t>(*v);
              // relocSeg << 16 is an int; | relocOff makes it a long.
              std::int64_t far = static_cast<std::int64_t>(static_cast<std::int32_t>(target_segment << 16)) | static_cast<std::int64_t>(target_offset);
              if (reloc.additive()) far += old;
              if (!write(address.flat, static_cast<std::uint32_t>(far), 4)) value.reset();
              else value = old;
              break;
            }
            default: break;  // 48-bit pointers and 32-bit offsets aren't fixed up
          }
          if (!value) {
            log_.append("Relocation does not exist in memory: " + shown(*target));
            break;
          }
          Value::List values;
          for (const std::int64_t v : reloc.values()) values.push_back(Value::integer(v));
          apply("relocation", {{"address", Value::text(at(address.flat))},
                               {"status", Value::text("applied")},
                               {"type", Value::integer(type)},
                               {"values", Value::list(std::move(values))},
                               {"length", Value::integer(length)}});
          if (reloc.additive()) break;
          if (*value <= 0 || *value >= 0xffff) break;
          offset = static_cast<std::uint32_t>(*value);
        }
      }
    }
  }

  void information_block() {
    const ne::InformationBlock& ib = wh_.info;
    std::uint64_t first = ~std::uint64_t{0};
    for (const Region& r : regions_) first = std::min(first, r.start);
    std::string text = "Title:  " + wh_.title + "\n";
    text += "Format: New Executable (NE) Windows\n";
    text += "CRC:    " + hex8(ib.ne_crc) + "\n";
    text += "\n";
    text += "Program Entry Point (CS:IP):   " + hex4(ib.entry_point_segment()) + ":" + hex4(ib.entry_point_offset()) + "\n";
    text += "Initial Stack Pointer (SS:SP): " + hex4(ib.stack_pointer_segment()) + ":" + hex4(ib.stack_pointer_offset()) + "\n";
    text += "Auto Data Segment Index:       " + hex4(ib.ne_autodata) + "\n";
    text += "Initial Heap Size:             " + hex4(ib.ne_heap) + "\n";
    text += "Initial Stack Size:            " + hex4(ib.ne_stack) + "\n";
    text += "Minimum Code Swap Size:        " + hex4(ib.ne_swaparea) + "\n";
    text += "\n";
    text += "Linker Version:  " + std::to_string(ib.ne_ver) + "." + std::to_string(ib.ne_rev) + "\n";
    text += "Target OS:       " + ib.target_os() + "\n";
    text += "Windows Version: " + std::to_string(ib.ne_expver >> 8) + "." + std::to_string(ib.ne_expver & 0xff) + "\n";
    text += "\n";
    text += "Program Flags:     " + hex2(ib.ne_flags_prog) + "\n" + ib.program_flags_string();
    text += "Application Flags: " + hex2(ib.ne_flags_app) + "\n" + ib.application_flags_string();
    text += "Other Flags:       " + hex2(ib.ne_flagsothers) + "\n" + ib.other_flags_string();
    comment(first, "PLATE", std::move(text));
  }

  const ne::NewExecutable& exe_;
  const ne::WindowsHeader& wh_;
  const ByteProvider& provider_;
  ProgramSink& sink_;
  const program::AddressSpace& space_;
  const compat::Profile& profile_;
  MessageLog& log_;
  std::vector<Region> regions_;
  std::map<std::uint64_t, std::uint64_t> block_ends_;
  std::map<std::uint64_t, std::uint8_t> patched_;
  std::vector<std::optional<SegAddr>> entries_;
  std::map<std::pair<std::string, std::string>, SegAddr> thunks_;
};

/// FilenameUtils.getBaseName: the name without its directory or extension.
std::string_view base_name(std::string_view path) {
  std::string_view name = file_name_of(path);
  if (const std::size_t dot = name.rfind('.'); dot != std::string_view::npos) name = name.substr(0, dot);
  return name;
}

class NeLoader final : public Loader {
 public:
  std::string_view name() const override { return kName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 50; }
  bool supports_libraries() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    if (provider.length() < 4) return specs;
    const ne::NewExecutable exe(provider, std::nullopt);  // an IoError: not one
    if (!exe.windows()) return specs;
    for (const lang::OpinionResult& r : environment.opinions.query(name(), std::to_string(exe.windows()->info.ne_magic), "")) {
      if (environment.languages.find(r.language) == nullptr) continue;
      specs.push_back(LoadSpec{std::string(kName), 0, r.language, r.compiler_spec, r.preferred, true});
    }
    if (specs.empty()) specs.push_back(LoadSpec{std::string(kName), 0, "", "", true, true});
    return specs;
  }

  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language,
                                      const ExistingProgram* into) const override {
    std::vector<Option> options = Loader::default_options(provider, spec, language, into);
    for (Option& o : library_options()) options.push_back(std::move(o));
    // AbstractOrdinalSupportLoader's.
    options.push_back(Option::boolean(std::string(kOrdinalLookupOption), true, argument("ordinalLookup")));
    options.back().state_key = "LOADER_OPTIONS";
    return options;
  }

  bool search_all_paths(const std::vector<Option>& options, const ByteProvider&, const LoadSpec&, const Environment&) const override {
    return ordinal_lookup(options);
  }
  bool ordinal_lookup(const std::vector<Option>& options) const override { return option_bool(options, kOrdinalLookupOption, true); }
  bool supports_ordinals() const override { return true; }
  int compare_library_names(std::string_view a, std::string_view b) const override { return java_compare_ignore_case(base_name(a), base_name(b)); }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    const program::AddressSpace& space = request.language.default_space();
    if (!space.segmented) {
      return fail(Errc::InvalidArgument, "java.lang.ClassCastException: class ghidra.program.model.address.GenericAddressSpace cannot be cast to class "
                                         "ghidra.program.model.address.SegmentedAddressSpace");
    }
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.format = std::string(kName);
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    (*sink)->attach("file", Attachment{request.provider.owner(), request.provider.bytes()});
    if (auto r = (*sink)->apply(detail::item("file_bytes", {{"name", Value::text(request.provider.name())},
                                                             {"attachment", Value::text("file")},
                                                             {"offset", Value::integer(0)},
                                                             {"size", Value::integer(static_cast<std::int64_t>(request.provider.length()))}}));
        !r) {
      return std::unexpected(r.error());
    }
    try {
      const ne::NewExecutable exe(request.provider, kSegmentStart, space.protected_mode);
      if (!exe.windows()) return fail(Errc::Io, "java.lang.NullPointerException");
      Builder builder(exe, request.provider, **sink, request.language, request.environment.profile, request.log);
      builder.load();
    } catch (const IoError& e) {
      return fail(Errc::Io, e.what());
    } catch (const LoadFailure& e) {
      return fail(Errc::Io, e.message);
    }
    // AbstractLibrarySupportLoader.doLoad: the processor's own blocks after the load.
    if (auto r = (*sink)->apply(detail::item("language_blocks", {})); !r) return std::unexpected(r.error());
    return {};
  }
};

}  // namespace

const Loader& detail::ne_loader() {
  static const NeLoader loader;
  return loader;
}

}  // namespace geryon::loaders
