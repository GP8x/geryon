#include "geryon/formats/ne/ne.hh"

#include <cstdio>

namespace geryon::formats::ne {

namespace {

constexpr std::string_view kTab = "        ";  // InformationBlock.TAB

/// Java's int index as BinaryReader.setPointerIndex takes it: a negative one reads nothing.
std::uint64_t at(std::int64_t index) { return static_cast<std::uint64_t>(index); }
/// Java's int addition, which wraps.
std::int32_t jadd(std::int32_t a, std::int32_t b) { return static_cast<std::int32_t>(static_cast<std::uint32_t>(a) + static_cast<std::uint32_t>(b)); }

/// LengthStringSet at the reader's index.
LengthString read_string(BinaryReader& r) {
  LengthString s;
  s.index = r.index();
  s.length = r.next_s8();
  if (s.length == 0) return s;
  const auto n = static_cast<std::uint8_t>(s.length);
  s.name = r.fixed_ascii_string(r.index(), n);  // not NUL-terminated
  r.skip(n);
  return s;
}

/// LengthStringOrdinalSet.
LengthString read_ordinal_string(BinaryReader& r) {
  LengthString s = read_string(r);
  if (s.length == 0) return s;
  s.ordinal = r.next_s16();
  return s;
}

InformationBlock read_info(BinaryReader& r, std::int32_t index, bool& valid) {
  InformationBlock b;
  r.set_index(at(index));
  b.ne_magic = r.next_s16();
  valid = b.ne_magic == IMAGE_NE_SIGNATURE;
  if (!valid) return b;  // InvalidWindowsHeaderException
  b.ne_ver = r.next_s8();
  b.ne_rev = r.next_s8();
  b.ne_enttab = r.next_s16();
  b.ne_cbenttab = r.next_s16();
  b.ne_crc = r.next_s32();
  b.ne_flags_prog = r.next_s8();
  b.ne_flags_app = r.next_s8();
  b.ne_autodata = r.next_s16();
  b.ne_heap = r.next_s16();
  b.ne_stack = r.next_s16();
  b.ne_csip = r.next_s32();
  b.ne_sssp = r.next_s32();
  b.ne_cseg = r.next_s16();
  b.ne_cmod = r.next_s16();
  b.ne_cbnrestab = r.next_s16();
  b.ne_segtab = r.next_s16();
  b.ne_rsrctab = r.next_s16();
  b.ne_restab = r.next_s16();
  b.ne_modtab = r.next_s16();
  b.ne_imptab = r.next_s16();
  b.ne_nrestab = r.next_s32();
  b.ne_cmovent = r.next_s16();
  b.ne_align = r.next_s16();
  b.ne_cres = r.next_s16();
  b.ne_exetyp = r.next_s8();
  b.ne_flagsothers = r.next_s8();
  b.ne_pretthunks = r.next_s16();
  b.ne_psegrefbytes = r.next_s16();
  b.ne_swaparea = r.next_s16();
  b.ne_expver = r.next_s16();
  return b;
}

/// SegmentTable: each segment's id the next open segment after the last one's minimum
/// allocation (SegmentedAddressSpace.getNextOpenSegment), or one more without a base.
std::vector<Segment> read_segments(BinaryReader& r, std::int32_t index, std::int16_t count, std::int16_t shift_count,
                                   std::optional<int> base_segment, bool protected_mode) {
  r.set_index(at(index));
  // (short) (0x01 << shiftAlignCount): Java masks the shift to five bits.
  const auto alignment = static_cast<std::int16_t>(1 << (shift_count & 0x1f));
  std::vector<Segment> segments;
  int current = base_segment.value_or(0);
  for (int i = 0; i < static_cast<std::uint16_t>(count); ++i) {
    Segment s;
    s.segment_id = current;
    s.offset = r.next_s16();
    s.length = r.next_s16();
    s.flagword = r.next_s16();
    s.min_alloc = r.next_s16();
    s.offset_aligned = static_cast<std::uint16_t>(s.offset) * static_cast<std::uint16_t>(alignment);
    if (s.has_relocations()) {
      const std::int32_t position = jadd(s.offset_aligned, static_cast<std::uint16_t>(s.length));
      BinaryReader rr = r.clone(at(position));
      const std::int16_t n = rr.next_s16();
      for (std::int16_t k = 0; k < n; ++k) {
        SegmentRelocation rel;
        rel.segment = s.segment_id;
        rel.type = rr.next_s8();
        rel.flagbyte = rr.next_s8();
        rel.offset = rr.next_s16();
        rel.target_segment = rr.next_s16();
        rel.target_offset = rr.next_s16();
        s.relocations.push_back(rel);
      }
    }
    int size = s.min_alloc & 0xffff;
    if (size == 0) size = 0x10000;
    if (base_segment) {
      // space.getAddress(curSegment, size - 1), then getNextOpenSegment.
      if (current > 0xffff) throw IoError("Segment is too large.");
      if (protected_mode) {
        current = (current + 8) & 0xfff8;
      } else {
        const std::int64_t end = (static_cast<std::int64_t>(current) << 4) + size - 1;
        current = static_cast<int>(end >> 4) + 1;
      }
    } else {
      current += 1;
    }
    segments.push_back(std::move(s));
  }
  return segments;
}

ResourceTable read_resources(BinaryReader& r, std::int32_t index) {
  ResourceTable t;
  t.index = index;
  r.set_index(at(index));
  t.alignment_shift = r.next_s16();
  while (true) {
    ResourceType type;
    type.type_id = r.next_s16();
    if (type.type_id == 0) break;
    type.count = r.next_s16();
    type.reserved = r.next_s32();
    for (int i = 0; i < static_cast<std::uint16_t>(type.count); ++i) {
      Resource res;
      res.file_offset = r.next_s16();
      res.file_length = r.next_s16();
      res.flagword = r.next_s16();
      res.resource_id = r.next_s16();
      res.handle = r.next_s16();
      res.usage = r.next_s16();
      if (static_cast<std::int16_t>(type.type_id & 0x7fff) == 0x06) {
        // ResourceStringTable: its bytes, and a string at each non-zero byte.
        res.string_table = true;
        const std::int32_t offset = t.offset_shifted(res), length = t.length_shifted(res);
        if (length < 0) throw IoError("NegativeArraySizeException: " + std::to_string(length));
        const std::vector<std::byte> bytes = r.bytes(at(offset), static_cast<std::uint64_t>(length));
        for (std::size_t k = 0; k < bytes.size();) {
          if (bytes[k] != std::byte{0}) {
            BinaryReader sr = r.clone(at(jadd(offset, static_cast<std::int32_t>(k))));
            LengthString s = read_string(sr);
            if (s.length == 0) break;
            k += static_cast<std::uint8_t>(s.length) + 1U;
            res.strings.push_back(std::move(s));
          } else {
            ++k;
          }
        }
      }
      type.resources.push_back(std::move(res));
    }
    t.types.push_back(std::move(type));
  }
  while (true) {
    ResourceName n;
    n.index = r.index();
    n.name = read_string(r);
    if (n.name.length == 0) break;
    t.names.push_back(std::move(n));
  }
  return t;
}

std::vector<LengthString> read_name_table(BinaryReader& r, std::int64_t index) {
  r.set_index(at(index));
  std::vector<LengthString> names;
  while (true) {
    LengthString s = read_ordinal_string(r);
    if (s.length == 0) break;
    names.push_back(std::move(s));
  }
  return names;
}

std::vector<EntryBundle> read_entries(BinaryReader& r, std::int32_t index) {
  r.set_index(at(index));
  std::vector<EntryBundle> bundles;
  while (true) {
    EntryBundle b;
    b.count = r.next_s8();
    if (b.count == 0) break;
    b.type = r.next_s8();
    if (b.type != 0) {
      for (int i = 0; i < static_cast<std::uint8_t>(b.count); ++i) {
        EntryPoint p;
        p.flagword = r.next_s8();
        if (b.moveable()) {
          p.instruction = r.next_s16();
          p.segment = r.next_s8();
        }
        p.offset = r.next_s16();
        b.points.push_back(p);
      }
    }
    bundles.push_back(std::move(b));
  }
  return bundles;
}

std::string hex4(unsigned v) {
  char buf[16];
  std::snprintf(buf, sizeof buf, "%04x", v);
  return buf;
}

}  // namespace

std::string InformationBlock::target_os() const {
  switch (static_cast<std::uint8_t>(ne_exetyp)) {
    case 0x00: return "Unknown";
    case 0x01: return "OS/2";
    case 0x02: return "Windows";
    case 0x08: return "Reserved 4";
    case 0x04: return "Windows 386";
    case 0x05: return "Borland Operating System Services";
    case 0x81: return "Pharlap 286 OS/2";
    case 0x82: return "Pharlap 286 Windows";
    default: return "null";
  }
}

std::string InformationBlock::application_flags_string() const {
  std::string out;
  const int type = ne_flags_app & 0x03;
  if (type == 0x01) {
    out += std::string(kTab) + "Full Screen\n";
  } else if (type == 0x02) {
    out += std::string(kTab) + "Windows P.M. API Compatible\n";
  } else if (type == 0x03) {
    out += std::string(kTab) + "Windows P.M. API\n";
  }
  if ((ne_flags_app & 0x80) != 0) out += std::string(kTab) + "Library Module\n";
  if ((ne_flags_app & 0x20) != 0) out += std::string(kTab) + "Link Errors\n";
  if ((ne_flags_app & 0x08) != 0) out += std::string(kTab) + "Load Code\n";
  if ((ne_flags_app & 0x40) != 0) out += std::string(kTab) + "Nonconforming\n";
  return out;
}

std::string InformationBlock::program_flags_string() const {
  std::string out;
  if ((ne_flags_prog & kProg80286) != 0) out += std::string(kTab) + "80286\n";
  if ((ne_flags_prog & kProg80386) != 0) out += std::string(kTab) + "80386\n";
  if ((ne_flags_prog & kProg8086) != 0) out += std::string(kTab) + "8086\n";
  if ((ne_flags_prog & kProgGlobalInit) != 0) out += std::string(kTab) + "Global Init\n";
  if ((ne_flags_prog & kProgSingleData) != 0) out += std::string(kTab) + "Single Data\n";
  if ((ne_flags_prog & kProgMultipleData) != 0) out += std::string(kTab) + "Multi Data\n";
  // FLAGS_PROG_NO_AUTO_DATA is 0: never set.
  if ((ne_flags_prog & kProgProtectedMode) != 0) out += std::string(kTab) + "Protected Mode\n";
  return out;
}

std::string InformationBlock::other_flags_string() const {
  std::string out;
  if ((ne_flagsothers & 0x80) != 0) out += std::string(kTab) + "WLO Application\n";
  if ((ne_flagsothers & 0x08) != 0) out += std::string(kTab) + "Gangload Area\n";
  if ((ne_flagsothers & 0x04) != 0) out += std::string(kTab) + "Proportional Font\n";
  if ((ne_flagsothers & 0x02) != 0) out += std::string(kTab) + "Protected Mode\n";
  if ((ne_flagsothers & 0x01) != 0) out += std::string(kTab) + "Long Name Support\n";
  return out;
}

std::string ResourceType::name() const {
  if ((type_id & 0x8000) == 0) return "UnknownResourceType_" + std::to_string(type_id);
  const int idx = type_id & 0x7fff;
  switch (idx) {
    case 0x01: return "Cursor";
    case 0x02: return "Bitmap";
    case 0x03: return "Icon";
    case 0x04: return "Menu";
    case 0x05: return "Dialog Box";
    case 0x06: return "String Table";
    case 0x07: return "Font Directory";
    case 0x08: return "Font";
    case 0x09: return "Accelerator Table";
    case 0x0a: return "Resource Data";
    case 0x0b: return "Message Table";
    case 0x0c: return "Cursor Directory";
    case 0x0e: return "Icon Directory";
    case 0x10: return "Version Information";
    default: return "Unknown_" + std::to_string(idx);
  }
}

std::int32_t ResourceTable::offset_shifted(const Resource& r) const {
  const auto shift = static_cast<std::uint16_t>(alignment_shift) & 0x1f;
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint16_t>(r.file_offset)) << shift);
}

std::int32_t ResourceTable::length_shifted(const Resource& r) const {
  const auto shift = static_cast<std::uint16_t>(alignment_shift) & 0x1f;
  return static_cast<std::int32_t>(static_cast<std::uint32_t>(static_cast<std::uint16_t>(r.file_length)) << shift);
}

std::string ResourceTable::resource_name(const Resource& r) const {
  if ((r.resource_id & 0x8000) != 0) return std::to_string(r.resource_id & 0x7fff);
  for (const ResourceName& n : names) {
    if (r.resource_id == static_cast<std::int64_t>(n.index) - index) return n.name.name;
  }
  if (r.resource_id >= 0 && static_cast<std::size_t>(r.resource_id) < names.size()) return names[static_cast<std::size_t>(r.resource_id)].name.name;
  return "NE - Resource - unknown id - " + hex4(static_cast<std::uint16_t>(r.resource_id));
}

NewExecutable::NewExecutable(const ByteProvider& provider, std::optional<int> base_segment, bool protected_mode) : provider_(&provider) {
  BinaryReader r(provider, true);
  // DOSHeader: OldDOSHeader's fields, then the rest only for an MZ.
  dos_signature_ = r.next_s16() == 0x5a4d;
  if (!dos_signature_) return;
  r.set_index(0x3c);
  e_lfanew_ = r.next_s32();
  bool valid = false;
  WindowsHeader h;
  h.info = read_info(r, e_lfanew_, valid);
  if (!valid) return;
  const InformationBlock& ib = h.info;
  h.segments = read_segments(r, jadd(ib.ne_segtab, e_lfanew_), ib.ne_cseg, ib.ne_align, base_segment, protected_mode);
  if (ib.ne_rsrctab != ib.ne_restab) h.resources = read_resources(r, jadd(ib.ne_rsrctab, e_lfanew_));
  h.resident_names = read_name_table(r, jadd(ib.ne_restab, e_lfanew_));
  h.imported_names_index = jadd(ib.ne_imptab, e_lfanew_);
  // ModuleReferenceTable: `count` offsets (a negative one reads none, but the array is as long
  // as the count unsigned), then a name for each, to the first empty one.
  r.set_index(at(jadd(ib.ne_modtab, e_lfanew_)));
  h.module_offsets.assign(static_cast<std::uint16_t>(ib.ne_cmod), 0);
  for (std::int16_t i = 0; i < ib.ne_cmod; ++i) h.module_offsets[static_cast<std::size_t>(i)] = r.next_s16();
  windows_ = std::move(h);
  for (const std::int16_t offset : windows_->module_offsets) {
    LengthString name = imported_name(offset);
    if (name.length == 0) break;
    windows_->module_names.push_back(std::move(name));
  }
  windows_->entries = read_entries(r, jadd(ib.ne_enttab, e_lfanew_));
  // NonResidentNameTable: at its file offset, not the header's.
  windows_->non_resident_names = read_name_table(r, ib.ne_nrestab);
  for (const LengthString& s : windows_->non_resident_names) {
    if (s.ordinal == 0) windows_->title = s.name;
  }
}

LengthString NewExecutable::imported_name(std::int16_t offset) const {
  const std::int32_t index = jadd(windows_ ? windows_->imported_names_index : 0, static_cast<std::uint16_t>(offset));
  BinaryReader r(*provider_, true, at(index));
  return read_string(r);
}

}  // namespace geryon::formats::ne
