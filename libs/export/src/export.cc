#include "geryon/export/export.hh"

#include <algorithm>
#include <fstream>

#include "geryon/copy/checksums.hh"
#include "geryon/db/packed.hh"
#include "geryon/listing/model.hh"
#include "geryon/listing/patches.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "c_export.hh"
#include "common.hh"
#include "hex_records.hh"
#include "listing_export.hh"
#include "xml_export.hh"

namespace geryon::exporting {

namespace {

using program::Address;
using detail::AtomicOut;
using detail::canceled_if;
using detail::Options;

/// Memory's bytes over a set, a chunk at a time, with how far along it is.
Result<void> each_byte_range(const program::Program& p, const program::AddressSet& set, const Request& r,
                             const std::function<void(Address, std::span<const std::byte>)>& take) {
  const std::uint64_t total = std::max<std::uint64_t>(set.count(), 1);
  std::uint64_t done = 0;
  std::vector<std::byte> chunk(1 << 16);
  for (const program::AddressSet::Range& range : set.ranges()) {
    for (std::uint64_t at = range.first.offset; at <= range.last.offset;) {
      const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), range.last.offset - at + 1));
      const Address a{range.first.space, at};
      if (auto read = p.read(a, std::span(chunk).first(n)); !read) return std::unexpected(read.error());
      take(a, std::span(chunk).first(n));
      done += n;
      if (auto c = canceled_if(r, static_cast<double>(done) / static_cast<double>(total)); !c) return c;
      if (at + n < at) break;
      at += n;
      if (at == 0) break;
    }
  }
  return {};
}

/// The first entry point in `set` (getExternalEntryPointIterator, in address order).
std::optional<Address> first_entry(const Source& s, const program::AddressSet& set) {
  if (s.model == nullptr) return std::nullopt;
  std::vector<Address> entries = s.model->entry_points();
  std::ranges::sort(entries);
  for (const Address& a : entries) {
    if (set.contains(a)) return a;
  }
  return std::nullopt;
}

Result<Report> gzf(const Source& s, const Request& r) {
  if (!s.buffer_file) return fail(Errc::InvalidArgument, "There's no saved program to pack");
  auto buffer = s.buffer_file();
  if (!buffer) return std::unexpected(buffer.error());
  db::PackedHeader header;
  header.item_name = s.program->name();
  header.content_type = "Program";
  header.file_type = 0;
  if (auto w = db::write_packed(*buffer, r.out, header); !w) return std::unexpected(w.error());
  Report report;
  std::error_code ec;
  report.bytes = std::filesystem::file_size(r.out, ec);
  return report;
}

Result<Report> original(const Source& s, const Request& r) {
  const program::Program& p = *s.program;
  const Options o{r.options};
  if (p.file_bytes().empty()) return fail(Errc::Unsupported, "Exporting a program with no file source bytes is not supported");
  const bool modified = o.flag("modified", true);
  const bool all = o.flag("directory", false);
  Report report;
  if (p.file_bytes().size() > 1 && !all) {
    report.notes.emplace_back("The program has more than one file source: only the first is exported (set directory to export each)");
  }
  if (all) {
    std::error_code ec;
    std::filesystem::create_directories(r.out, ec);
    if (ec) return fail(Errc::Io, "Failed to create directory: " + r.out.string());
  }
  for (std::size_t i = 0; i < p.file_bytes().size(); ++i) {
    const program::FileBytes& fb = p.file_bytes()[i];
    const std::filesystem::path out = all ? r.out / (r.out.filename().string() + "." + std::to_string(i)) : r.out;
    const std::vector<std::pair<std::uint64_t, std::vector<std::byte>>> relocated =
        modified ? copy::relocation_bytes(p, fb) : std::vector<std::pair<std::uint64_t, std::vector<std::byte>>>{};
    // OriginalFileExporter puts every applied relocation's bytes back, over a patch there too.
    if (modified && s.model != nullptr && !relocated.empty()) {
      listing::PatchQuery q;
      q.unrecorded = false;
      if (auto patches = listing::find_patches(*s.model, q)) {
        for (const listing::PatchRow& row : patches->rows) {
          if (!row.file_offset || row.file != fb.name) continue;
          const std::uint64_t first = *row.file_offset - static_cast<std::uint64_t>(fb.file_offset), end = first + row.length;
          for (const auto& [offset, bytes] : relocated) {
            if (offset < end && offset + bytes.size() > first) {
              report.notes.push_back("The patch at " + program::ghidra_address_string(row.address) +
                                     " falls on a relocation, whose original bytes the export puts back there");
              break;
            }
          }
        }
      }
    }
    AtomicOut file(out);
    if (!file.ok()) return fail(Errc::Io, "Can't write " + out.string());
    const auto size = static_cast<std::uint64_t>(fb.size);
    std::vector<std::byte> chunk(1 << 16);
    for (std::uint64_t at = 0; at < size;) {
      const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), size - at));
      const auto part = std::span(chunk).first(n);
      if (auto read = p.read_file_bytes(fb, at, part, modified); !read) return std::unexpected(read.error());
      for (const auto& [offset, bytes] : relocated) {
        for (std::size_t k = 0; k < bytes.size(); ++k) {
          if (offset + k >= at && offset + k < at + n) part[static_cast<std::size_t>(offset + k - at)] = bytes[k];
        }
      }
      file.write(part);
      at += n;
      if (auto c = canceled_if(r, static_cast<double>(at) / static_cast<double>(std::max<std::uint64_t>(size, 1))); !c) return std::unexpected(c.error());
    }
    auto done = file.commit();
    if (!done) return std::unexpected(done.error());
    report.bytes += *done;
    if (all) report.notes.push_back("Exported " + fb.name + " to " + out.string());
    if (!all) break;
  }
  return report;
}

Result<Report> raw(const Source& s, const Request& r) {
  const program::Program& p = *s.program;
  const Options o{r.options};
  // BinaryExporter: every initialized range, non-loaded blocks too, end to end.
  program::AddressSet set = o.flag("loaded_only", false) ? p.loaded_and_initialized() : p.all_initialized();
  if (r.within) set = set.intersection(*r.within);
  if (set.empty()) return fail(Errc::InvalidArgument, "There are no initialized bytes to export");
  AtomicOut file(r.out);
  if (!file.ok()) return fail(Errc::Io, "Can't write " + r.out.string());
  if (auto each = each_byte_range(p, set, r, [&](Address, std::span<const std::byte> bytes) { file.write(bytes); }); !each) return std::unexpected(each.error());
  auto done = file.commit();
  if (!done) return std::unexpected(done.error());
  return Report{*done, {}};
}

/// The initialized memory of one space that the hex formats write.
Result<program::AddressSet> hex_set(const Source& s, const Request& r, std::uint64_t limit) {
  const program::Program& p = *s.program;
  const Options o{r.options};
  const auto space_name = r.options.find("space");
  const program::AddressSpace* space = space_name != r.options.end() ? p.addresses().find(space_name->second) : p.addresses().default_space();
  if (space == nullptr) return fail(Errc::NotFound, "No address space " + (space_name != r.options.end() ? space_name->second : std::string()));
  program::AddressSet set;
  for (const program::MemoryBlock& b : p.blocks()) {
    if (b.initialized() && b.start.space == space) set.add(b.start, b.end());
  }
  if (r.within) set = set.intersection(*r.within);
  if (set.empty()) return fail(Errc::InvalidArgument, "There are no initialized bytes in " + space->name + " to export");
  if (set.last().offset > limit) return fail(Errc::Unsupported, "Addresses past 0x" + [&] {
    char b[24];
    std::snprintf(b, sizeof b, "%llx", static_cast<unsigned long long>(limit));
    return std::string(b);
  }() + " can't be written in this format");
  (void)o;
  return set;
}

Result<Report> ihex(const Source& s, const Request& r) {
  const Options o{r.options};
  auto set = hex_set(s, r, 0xffffffffULL);
  if (!set) return std::unexpected(set.error());
  const int size = static_cast<int>(std::clamp<std::int64_t>(o.number("record_size", 16), 1, 255));
  AtomicOut file(r.out);
  if (!file.ok()) return fail(Errc::Io, "Can't write " + r.out.string());
  detail::IntelHex hex(size, o.flag("align", false), [&](const std::string& line) { file.line(line); });
  if (auto each = each_byte_range(*s.program, *set, r, [&](Address a, std::span<const std::byte> bytes) {
        for (std::size_t i = 0; i < bytes.size(); ++i) hex.add(a.offset + i, static_cast<std::uint8_t>(bytes[i]));
      });
      !each) {
    return std::unexpected(each.error());
  }
  const std::optional<Address> entry = first_entry(s, *set);
  hex.finish(entry ? std::optional<std::uint64_t>(entry->offset) : std::nullopt);
  auto done = file.commit();
  if (!done) return std::unexpected(done.error());
  return Report{*done, {}};
}

Result<Report> srec(const Source& s, const Request& r) {
  const Options o{r.options};
  auto set = hex_set(s, r, 0xffffffffULL);
  if (!set) return std::unexpected(set.error());
  const int size = static_cast<int>(std::clamp<std::int64_t>(o.number("record_size", 16), 1, 250));
  const std::optional<Address> entry = first_entry(s, *set);
  const std::uint64_t widest = std::max(set->last().offset, entry ? entry->offset : 0);
  const int width = widest <= 0xffff ? 2 : widest <= 0xffffff ? 3 : 4;
  AtomicOut file(r.out);
  if (!file.ok()) return fail(Errc::Io, "Can't write " + r.out.string());
  detail::SRecords records(size, width, [&](const std::string& line) { file.line(line); });
  records.header(s.program->name());
  if (auto each = each_byte_range(*s.program, *set, r, [&](Address a, std::span<const std::byte> bytes) {
        for (std::size_t i = 0; i < bytes.size(); ++i) records.add(a.offset + i, static_cast<std::uint8_t>(bytes[i]));
      });
      !each) {
    return std::unexpected(each.error());
  }
  records.finish(entry ? std::optional<std::uint64_t>(entry->offset) : std::nullopt);
  auto done = file.commit();
  if (!done) return std::unexpected(done.error());
  return Report{*done, {}};
}

}  // namespace

const std::vector<Format>& formats() {
  static const std::vector<Format> all = {
      {"gzf", "Ghidra Zip File (GZF)", "The whole program, lossless, as Ghidra packs it: what Ghidra imports back.", ".gzf", true, false},
      {"original", "Original File", "The file the program was imported from, with its patches (relocations put back), or as it was.", "", false, false},
      {"raw", "Raw Bytes", "Initialized memory's bytes end to end, with no gaps.", ".bin", false, true},
      {"ihex", "Intel HEX", "One address space's bytes as Intel HEX records, for firmware tools.", ".hex", false, true},
      {"srec", "Motorola S-records", "One address space's bytes as S-records (S1, S2 or S3 by the widest address).", ".srec", false, true},
      {"text", "Listing as Text", "The listing as it shows, its fields in columns, as plain text.", ".txt", false, true},
      {"html", "Listing as HTML", "The listing as it shows, colored, with its references as links, in one self-contained page.", ".html", false, true},
      {"xml", "XML", "The program in Ghidra's XML, as File > Export > XML writes it, its bytes in a .bytes file beside it: what Ghidra imports back.", ".xml", true, true},
      {"c", "C (decompiled)", "Every function decompiled, in a .c, with a .h beside it of the program's types, equates and the functions' prototypes.", ".c", false, true},
  };
  return all;
}

const Format* format(std::string_view id) {
  const auto& all = formats();
  const auto it = std::ranges::find(all, id, &Format::id);
  return it == all.end() ? nullptr : &*it;
}

Result<Report> run(const Source& s, const Request& r) {
  if (s.program == nullptr) return fail(Errc::InvalidArgument, "No program to export");
  const Format* f = format(r.format);
  if (f == nullptr) return fail(Errc::NotFound, "No export format " + r.format);
  if (r.within && !f->selection) return fail(Errc::InvalidArgument, std::string(f->name) + " exports the whole program, not a selection");
  if (r.out.empty()) return fail(Errc::InvalidArgument, "Say where to write it");
  if (r.format == "gzf") return gzf(s, r);
  if (r.format == "original") return original(s, r);
  if (r.format == "raw") return raw(s, r);
  if (r.format == "ihex") return ihex(s, r);
  if (r.format == "text" || r.format == "html") return detail::listing_export(s, r, r.format == "html");
  if (r.format == "xml") return detail::xml_export(s, r);
  if (r.format == "c") return detail::c_export(s, r);
  return srec(s, r);
}

}  // namespace geryon::exporting
