// The device-tree analyzers: Device Tree (DTB/DTBO) Analyzer (DtbAnalyzer, an Android DT table and
// its FDTs) and Flattened Device Tree (FDT/DTB/DTBO) Analyzer (FdtAnalyzer, FDTs back to back),
// FileFormatAnalyzers over a Raw Binary import in the big-endian DATA language, with FdtHeader's
// markup. Two fixes: a structure token the markup doesn't know (the padding before version 16 puts
// before a long property's value) ends the structure block, where Java's loop never ends, and an
// FDT that gives no size ends the walk.

#include <array>
#include <cstdint>
#include <optional>
#include <map>
#include <string>
#include <vector>

#include "analyzers.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "header_annotations.hh"

namespace geryon::analysis {

namespace {

using headers::Flat;
using headers::JavaException;
using headers::Type;
using headers::TypePtr;
using program::Address;

constexpr std::uint32_t kFdtMagic = 0xd00dfeed, kDtTableMagic = 0xd7b7ab1e;
constexpr std::int32_t kBeginNode = 1, kEndNode = 2, kProp = 3, kNop = 4, kEnd = 9;

/// BinaryReader over the program's memory, big-endian, from an address.
class Reader {
 public:
  Reader(Flat& api, Address base) : api_(api), base_(base) {}
  void seek(std::int64_t index) { index_ = index; }
  [[nodiscard]] std::int64_t index() const { return index_; }
  [[nodiscard]] std::int32_t peek_int() { return int_at(index_); }
  std::int32_t next_int() {
    const std::int32_t v = int_at(index_);
    index_ += 4;
    return v;
  }
  /// readAsciiString(index): up to a NUL.
  [[nodiscard]] std::string ascii_at(std::int64_t index) {
    std::string out;
    for (std::int64_t i = index;; ++i) {
      const std::uint8_t b = api_.bytes(at(i), 1)[0];
      if (b == 0) break;
      out += static_cast<char>(b);
    }
    return out;
  }
  std::vector<std::uint8_t> next_bytes(int n) {
    std::vector<std::uint8_t> out = n == 0 ? std::vector<std::uint8_t>{} : api_.bytes(at(index_), n);
    index_ += n;
    return out;
  }

 private:
  [[nodiscard]] Address at(std::int64_t index) const { return Flat::add(base_, index); }
  [[nodiscard]] std::int32_t int_at(std::int64_t index) {
    const std::vector<std::uint8_t> b = api_.bytes(at(index), 4);
    return static_cast<std::int32_t>((std::uint32_t{b[0]} << 24) | (std::uint32_t{b[1]} << 16) | (std::uint32_t{b[2]} << 8) | b[3]);
  }

  Flat& api_;
  Address base_;
  std::int64_t index_ = 0;
};

[[nodiscard]] std::int64_t aligned4(std::int64_t v) { return (v + 3) & ~std::int64_t{3}; }

/// DtbUtil.isCorrectLoader, and the magic at the default space's 0.
[[nodiscard]] bool magic_at_zero(const program::Program& p, std::uint32_t magic) {
  if (p.option("Program Information", "Executable Format").value_or("") != "Raw Binary") return false;
  const program::AddressSpace* space = p.addresses().default_space();
  std::uint32_t v = 0;
  for (std::uint64_t i = 0; i < 4; ++i) {
    const program::MemoryBlock* b = p.block_at(Address{space, i});
    if (b == nullptr || !b->initialized()) return false;
    std::array<std::byte, 1> one{};
    if (!p.read_block(*b, i - b->start.offset, one)) return false;
    v = (v << 8) | static_cast<std::uint8_t>(one[0]);
  }
  return v == magic;
}

/// FdtHeader: read at the reader's place, then marked up.
class FdtHeader {
 public:
  explicit FdtHeader(Reader& r) {
    magic_ = r.next_int();
    if (static_cast<std::uint32_t>(magic_) != kFdtMagic) throw JavaException("java.io.IOException", "Invalid FDT Header magic.");
    totalsize_ = r.next_int();
    off_dt_struct_ = r.next_int();
    off_dt_strings_ = r.next_int();
    off_mem_rsvmap_ = r.next_int();
    version_ = r.next_int();
    last_comp_version_ = r.next_int();
    if (version_ >= 2) r.next_int();  // boot_cpuid_phys
    if (version_ >= 3) size_dt_strings_ = r.next_int();
    if (version_ == 17) r.next_int();  // size_dt_struct
    if (version_ > 17) throw JavaException("java.io.IOException", "Unsupported FDT Header version: " + std::to_string(version_));
  }

  [[nodiscard]] std::int32_t total_size() const { return totalsize_; }

  [[nodiscard]] TypePtr type() const {
    auto t = Type::structure({}, "fdt_header");
    for (const char* f : {"magic", "totalsize", "off_dt_struct", "off_dt_strings", "off_mem_rsvmap", "version", "last_comp_version"}) t->add(headers::dt::dword(), f);
    if (version_ >= 2) t->add(headers::dt::dword(), "boot_cpuid_phys");
    if (version_ >= 3) t->add(headers::dt::dword(), "size_dt_strings");
    if (version_ >= 17) t->add(headers::dt::dword(), "size_dt_struct");
    return t;
  }

  void markup(Flat& api, Address header) {
    const TypePtr t = type();
    const headers::Data data = api.create_data(header, t);
    api.create_fragment(std::nullopt, t->name, header, data.length);
    // The strings first, for the properties' names.
    markup_strings(api, header);
    markup_structure(api, header);
    // createMemoryReference(the off_mem_rsvmap component, the map).
    api.add_memory_reference(Flat::add(header, 16), Flat::add(header, off_mem_rsvmap_), "DATA", api.editor().user_source(), 0);
  }

 private:
  void markup_strings(Flat& api, Address header) {
    Address at = Flat::add(header, off_dt_strings_);
    api.add_memory_reference(Flat::add(header, 12), at, "DATA", api.editor().user_source(), 0);
    std::int64_t size = 0;
    while (!api.canceled()) {
      // createData(at, StringDataType): its length up to and with the NUL.
      int length = 0;
      std::string value;
      for (;; ++length) {
        const std::uint8_t b = api.bytes(Flat::add(at, length), 1)[0];
        if (b == 0) {
          ++length;
          break;
        }
        value += static_cast<char>(b);
      }
      const headers::Data d = api.create_data_length(at, headers::dt::string(), length);
      api.create_fragment(std::nullopt, "string", at, d.length);
      strings_[static_cast<std::int32_t>(at.offset - header.offset - static_cast<std::uint64_t>(static_cast<std::uint32_t>(off_dt_strings_)))] = value;
      at = Flat::add(at, d.length);
      size += d.length;
      if (size >= size_dt_strings_) break;
    }
  }

  void markup_structure(Flat& api, Address header) {
    Address at = Flat::add(header, off_dt_struct_);
    api.add_memory_reference(Flat::add(header, 8), at, "DATA", api.editor().user_source(), 0);
    Reader r(api, at);
    while (!api.canceled()) {
      const std::int32_t token = r.peek_int();
      if (token == kBeginNode) {
        r.next_int();
        const std::string name = r.ascii_at(r.index());
        const auto name_length = static_cast<int>(aligned4(static_cast<std::int64_t>(name.size()) + 1));
        (void)r.next_bytes(name_length);
        auto t = Type::structure({}, "fdt_node_header_" + std::to_string(name.size()));
        t->add(headers::dt::dword(), "tag").add(headers::dt::string(), "name", {}, name_length);
        api.create_data(at, t);
        api.create_fragment(std::nullopt, "FDT_BEGIN_NODE", at, t->length());
        api.set_comment(at, edit::CommentKind::Plate, "FDT_BEGIN_NODE: " + name);
        at = Flat::add(at, t->length());
      } else if (token == kProp) {
        r.next_int();  // tag
        const std::int32_t raw_length = r.next_int();
        const std::int32_t name_offset = r.next_int();
        const auto length = static_cast<int>(aligned4(raw_length));
        const std::vector<std::uint8_t> data = r.next_bytes(length);
        // StringUtilities.isAsciiChar of the first byte, as an int.
        const bool text = length > 0 && static_cast<std::int8_t>(data[0]) >= 0x20;
        auto t = Type::structure({}, "fdt_property_" + std::to_string(length) + (text ? "_s" : ""));
        t->add(headers::dt::dword(), "tag").add(headers::dt::dword(), "len").add(headers::dt::dword(), "nameoff");
        if (length > 0) {
          if (text) {
            t->add(headers::dt::string(), "data", {}, length);
          } else {
            t->add(Type::array(headers::dt::byte(), length), "data");
          }
        }
        api.create_data(at, t);
        api.create_fragment(std::nullopt, "FDT_PROP", at, t->length());
        const auto name = strings_.find(name_offset);
        api.set_comment(at, edit::CommentKind::Plate, "FDT_PROP: \n" + (name != strings_.end() ? name->second : std::string()) + " = " + data_text(data, text));
        at = Flat::add(at, t->length());
      } else if (token == kEndNode || token == kNop || token == kEnd) {
        r.next_int();
        const char* what = token == kEndNode ? "FDT_END_NODE" : token == kNop ? "FDT_NOP" : "FDT_END";
        api.create_dword(at);
        api.create_fragment(std::nullopt, what, at, 4);
        api.set_comment(at, edit::CommentKind::Plate, what);
        at = Flat::add(at, 4);
        if (token == kEnd) return;
      } else {
        return;  // a fix: Java's loop never leaves a token it doesn't know
      }
    }
  }

  /// FdtProperty.getDataAsString: the text, trimmed, or the bytes in hex.
  static std::string data_text(const std::vector<std::uint8_t>& data, bool text) {
    if (data.empty()) return "<empty>";
    if (!text) {
      static constexpr char kHex[] = "0123456789abcdef";
      std::string out;
      for (const std::uint8_t b : data) {
        out += kHex[b >> 4];
        out += kHex[b & 0xf];
      }
      return out;
    }
    // new String(data).trim(): UTF-8, then what's <= ' ' off both ends.
    std::string s = program::java_string(data, "UTF-8").value_or("");
    std::size_t first = 0, last = s.size();
    while (first < last && static_cast<unsigned char>(s[first]) <= 0x20) ++first;
    while (last > first && static_cast<unsigned char>(s[last - 1]) <= 0x20) --last;
    return s.substr(first, last - first);
  }

  std::int32_t magic_ = 0, totalsize_ = 0, off_dt_struct_ = 0, off_dt_strings_ = 0, off_mem_rsvmap_ = 0, version_ = 0, last_comp_version_ = 0;
  std::int32_t size_dt_strings_ = 0;
  std::map<std::int32_t, std::string> strings_;
};

/// A FileFormatAnalyzer: FORMAT_ANALYSIS, a byte analyzer, on by default; what analyze throws is
/// logged and gives false.
class DeviceTreeAnalyzer : public Analyzer {
 public:
  DeviceTreeAnalyzer(std::string name, std::string description, std::uint32_t magic) : Analyzer(std::move(name), std::move(description), AnalyzerType::Byte), magic_(magic) {
    set_priority(priority::kFormat);
    set_default_enabled(true);
  }
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return magic_at_zero(p, magic_); }

  Result<bool> added(Manager& manager, const program::AddressSet&) override {
    Flat api(manager, name());
    try {
      // DtbUtil.isCorrectProcessor.
      const program::Program& p = manager.program();
      if (p.language().processor != "DATA" || !p.big_endian()) {
        manager.log(name(), p.name() + " must use \"Data Big-Endian\" processor module.");
        return false;
      }
      return analyze(api);
    } catch (const JavaException& e) {
      manager.log(name(), e.text());
      return false;
    } catch (const headers::Fatal& f) {
      return std::unexpected(f.error);
    }
  }

 protected:
  virtual bool analyze(Flat& api) = 0;

 private:
  std::uint32_t magic_;
};

class FdtAnalyzer final : public DeviceTreeAnalyzer {
 public:
  FdtAnalyzer() : DeviceTreeAnalyzer("Flattened Device Tree (FDT/DTB/DTBO) Analyzer", "Analyzes Flattened Device Tree (FDT) files.", kFdtMagic) {}

 protected:
  bool analyze(Flat& api) override {
    const std::optional<Address> max = api.max_address();
    Address at = api.to_addr(0);
    while (!api.canceled()) {
      if (!max || !(at < *max)) break;
      Reader r(api, at);
      FdtHeader header(r);
      header.markup(api, at);
      if (header.total_size() <= 0) break;  // a fix: no size, no next one
      at = Flat::add(at, static_cast<std::uint32_t>(header.total_size()));
    }
    return true;
  }
};

class DtbAnalyzer final : public DeviceTreeAnalyzer {
 public:
  DtbAnalyzer() : DeviceTreeAnalyzer("Device Tree (DTB/DTBO) Analyzer", "Analyzes Device Tree (DTB/DTBO) files.", kDtTableMagic) {}

 protected:
  bool analyze(Flat& api) override {
    const Address base = api.to_addr(0);
    Reader r(api, base);
    // DtTableHeader, its entries read as it's read.
    if (static_cast<std::uint32_t>(r.next_int()) != kDtTableMagic) throw JavaException("java.io.IOException", "Invalid DTB Header magic.");
    r.next_int();  // total_size
    r.next_int();  // header_size
    const std::int32_t entry_size = r.next_int();
    const std::int32_t entry_count = r.next_int();
    const std::int32_t entries_offset = r.next_int();
    r.next_int();  // page_size
    r.next_int();  // version
    struct Entry {
      std::int32_t size = 0, offset = 0;
      std::optional<FdtHeader> fdt;  ///< read with the table, as DtTableEntry reads it
    };
    std::vector<Entry> entries;
    r.seek(static_cast<std::uint32_t>(entries_offset));
    for (std::int32_t i = 0; i < entry_count; ++i) {
      Entry e;
      e.size = r.next_int();
      e.offset = r.next_int();
      for (int j = 0; j < 6; ++j) r.next_int();  // id, rev, custom[4]
      Reader at_fdt(api, base);
      at_fdt.seek(static_cast<std::uint32_t>(e.offset));
      if (static_cast<std::uint32_t>(at_fdt.peek_int()) == kFdtMagic) e.fdt.emplace(at_fdt);
      entries.push_back(std::move(e));
    }
    auto header_type = Type::structure({}, "DtTableHeader");
    for (const char* f : {"magic", "total_size", "header_size", "dt_entry_size", "dt_entry_count", "dt_entries_offset", "page_size", "version"}) {
      header_type->add(headers::dt::dword(), f);
    }
    api.create_data(base, header_type);
    create_fragment(api, "DtTableHeader", base, Flat::add(base, header_type->length()));
    auto entry_type = Type::structure({}, "DtTableEntry");
    entry_type->add(headers::dt::dword(), "dt_size").add(headers::dt::dword(), "dt_offset").add(headers::dt::dword(), "id").add(headers::dt::dword(), "rev");
    entry_type->add(Type::array(headers::dt::dword(), 4), "custom");
    Address entry_at = api.to_addr_int(entries_offset);
    for (std::size_t i = 0; i < entries.size(); ++i) {
      if (api.canceled()) break;
      Entry& e = entries[i];
      const std::string fragment = "DtTableEntry_" + std::to_string(i);
      api.create_data(entry_at, entry_type);
      const Address entry_end = Flat::add(entry_at, static_cast<std::uint32_t>(entry_size));
      create_fragment(api, fragment, entry_at, entry_end);
      // The dt_offset component's reference.
      api.add_memory_reference(Flat::add(entry_at, 4), api.to_addr_int(e.offset), "DATA", api.editor().analysis_source(), 0);
      const Address data = api.to_addr_int(e.offset);
      create_fragment(api, fragment, data, Flat::add(data, static_cast<std::uint32_t>(e.size)));
      entry_at = entry_end;
      if (e.fdt) e.fdt->markup(api, data);
    }
    return true;
  }

 private:
  /// FileFormatAnalyzer.createFragment(program, name, start, end): [start, end).
  static void create_fragment(Flat& api, const std::string& name, Address start, Address end) {
    api.create_fragment(std::nullopt, name, start, static_cast<std::int64_t>(end.offset - start.offset));
  }
};

}  // namespace

void add_device_tree_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<DtbAnalyzer>());
  out.push_back(std::make_unique<FdtAnalyzer>());
}

}  // namespace geryon::analysis
