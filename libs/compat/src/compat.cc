#include "geryon/compat/compat.hh"

#include <algorithm>
#include <array>
#include <utility>

#include "geryon/base/version.hh"

// Defines geryon::compat::generated::kProfiles and the tables it points to.
#include "geryon/compat/profiles.inc"

namespace geryon::compat {

std::string_view translated_class(std::string_view stored) {
  // Every ClassTranslator.put in Ghidra 12.2's sources, by old name.
  static constexpr std::pair<std::string_view, std::string_view> kRenamed[] = {
      {"ghidra.app.plugin.core.data.mbcs.MBCSDataType", "ghidra.program.model.data.StringDataType"},
      {"ghidra.app.plugin.data.MBCSDataType", "ghidra.program.model.data.StringDataType"},
      {"ghidra.app.plugin.exceptionhandlers.gcc.datatype.SignedLeb128DataType", "ghidra.program.model.data.SignedLeb128DataType"},
      {"ghidra.app.plugin.exceptionhandlers.gcc.datatype.UnsignedLeb128DataType", "ghidra.program.model.data.UnsignedLeb128DataType"},
      {"ghidra.app.plugin.prototype.MicrosoftCodeAnalyzerPlugin.dataTypes.GuidDataType", "ghidra.app.util.datatype.microsoft.GuidDataType"},
      {"ghidra.app.plugin.prototype.data.BitmapResourceDataType", "ghidra.program.model.data.BitmapResourceDataType"},
      {"ghidra.app.plugin.prototype.data.DialogResourceDataType", "ghidra.program.model.data.DialogResourceDataType"},
      {"ghidra.app.plugin.prototype.data.IconResourceDataType", "ghidra.program.model.data.IconResourceDataType"},
      {"ghidra.app.plugin.prototype.data.MUIResourceDataType", "ghidra.app.util.datatype.microsoft.MUIResourceDataType"},
      {"ghidra.app.plugin.prototype.data.MenuResourceDataType", "ghidra.program.model.data.MenuResourceDataType"},
      {"ghidra.app.plugin.prototype.data.WEVTResourceDataType", "ghidra.app.util.datatype.microsoft.WEVTResourceDataType"},
      {"ghidra.app.util.bin.format.microsoft.GuidDataType", "ghidra.app.util.datatype.microsoft.GuidDataType"},
      {"ghidra.program.model.data.Addr32shft", "ghidra.program.model.data.ShiftedAddressDataType"},
      {"ghidra.program.model.data.Addr32shftDataType", "ghidra.program.model.data.ShiftedAddressDataType"},
      {"ghidra.program.model.data.AsciiDataType", "ghidra.program.model.data.CharDataType"},
      {"ghidra.program.model.data.FileTime", "ghidra.program.model.data.FileTimeDataType"},
      {"ghidra.program.model.data.ImageBaseOffset32", "ghidra.program.model.data.IBO32DataType"},
      {"ghidra.program.model.data.ImageBaseOffset32DataType", "ghidra.program.model.data.IBO32DataType"},
      {"ghidra.program.model.data.ImageBaseOffset64", "ghidra.program.model.data.IBO64DataType"},
      {"ghidra.program.model.data.ImageBaseOffset64DataType", "ghidra.program.model.data.IBO64DataType"},
      {"ghidra.program.model.data.MacintoshTimeStamp", "ghidra.program.model.data.MacintoshTimeStampDataType"},
      {"ghidra.program.model.data.Pointer16", "ghidra.program.model.data.Pointer16DataType"},
      {"ghidra.program.model.data.Pointer24", "ghidra.program.model.data.Pointer24DataType"},
      {"ghidra.program.model.data.Pointer32", "ghidra.program.model.data.Pointer32DataType"},
      {"ghidra.program.model.data.Pointer40", "ghidra.program.model.data.Pointer40DataType"},
      {"ghidra.program.model.data.Pointer48", "ghidra.program.model.data.Pointer48DataType"},
      {"ghidra.program.model.data.Pointer56", "ghidra.program.model.data.Pointer56DataType"},
      {"ghidra.program.model.data.Pointer64", "ghidra.program.model.data.Pointer64DataType"},
      {"ghidra.program.model.data.Pointer8", "ghidra.program.model.data.Pointer8DataType"},
      {"ghidra.program.model.data.SegmentedCodePointer", "ghidra.program.model.data.SegmentedCodePointerDataType"},
      {"ghidra.program.model.data.ThreeByteDataType", "ghidra.program.model.data.UnsignedInteger3DataType"},
      {"ghidra.program.model.data.Undefined1", "ghidra.program.model.data.Undefined1DataType"},
      {"ghidra.program.model.data.Undefined2", "ghidra.program.model.data.Undefined2DataType"},
      {"ghidra.program.model.data.Undefined3", "ghidra.program.model.data.Undefined3DataType"},
      {"ghidra.program.model.data.Undefined4", "ghidra.program.model.data.Undefined4DataType"},
      {"ghidra.program.model.data.Undefined5", "ghidra.program.model.data.Undefined5DataType"},
      {"ghidra.program.model.data.Undefined6", "ghidra.program.model.data.Undefined6DataType"},
      {"ghidra.program.model.data.Undefined7", "ghidra.program.model.data.Undefined7DataType"},
      {"ghidra.program.model.data.Undefined8", "ghidra.program.model.data.Undefined8DataType"},
  };
  const auto it = std::ranges::lower_bound(kRenamed, stored, {}, &std::pair<std::string_view, std::string_view>::first);
  return it != std::end(kRenamed) && it->first == stored ? it->second : stored;
}

std::optional<int> Profile::lookup(std::span<const IdEntry> table, std::string_view name) {
  // Tables are generated sorted by name.
  auto it = std::ranges::lower_bound(table, name, {}, &IdEntry::name);
  if (it != table.end() && it->name == name) return it->id;
  return std::nullopt;
}

std::optional<std::size_t> Profile::default_organization() const {
  constexpr std::array<SizeAlignment, 4> kSizes{{{1, 1}, {2, 2}, {4, 4}, {8, 8}}};
  for (std::size_t i = 0; i < organizations.size(); ++i) {
    const DataOrganization& o = organizations[i];
    const bool sizes = o.pointer_size == 4 && o.char_size == 1 && o.signed_char && o.wchar_size == 2 && o.short_size == 2 && o.int_size == 4 &&
                       o.long_size == 4 && o.long_long_size == 8 && o.float_size == 4 && o.double_size == 8 && o.long_double_size == 8;
    const bool aligns = o.absolute_max_alignment == 0 && o.machine_alignment == 8 && o.default_alignment == 1 && o.default_pointer_alignment == 4 &&
                        std::ranges::equal(o.size_alignment, kSizes, [](const SizeAlignment& a, const SizeAlignment& b) { return a.size == b.size && a.alignment == b.alignment; });
    // DataOrganizationImpl.getDefaultOrganization: little-endian, its bit-fields packed as
    // BitFieldPackingImpl's defaults (not Microsoft's, aligned by type, no zero-length boundary).
    const bool rest = !o.big_endian && !o.bitfield_ms_convention && o.bitfield_type_alignment && o.bitfield_zero_length_boundary == 0;
    if (sizes && aligns && rest) return i;
  }
  return std::nullopt;
}

bool Profile::invalid_symbol_code_point(char32_t cp) const {
  const auto ranges = symbol_name_invalid;
  const auto value = static_cast<std::int32_t>(cp);
  const auto it = std::ranges::upper_bound(ranges, value, {}, &CodePointRange::first);
  return it != ranges.begin() && value <= std::prev(it)->last;
}

std::string Profile::replace_invalid_symbol_chars(std::string_view s) const {
  std::string out;
  for (std::size_t i = 0; i < s.size();) {
    const auto b = static_cast<unsigned char>(s[i]);
    const std::size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 1;
    char32_t cp = n == 1 ? b : b & (0x7fU >> n);
    for (std::size_t k = 1; k < n && i + k < s.size(); ++k) cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3fU);
    if (invalid_symbol_code_point(cp)) {
      out += '_';
    } else {
      out.append(s.substr(i, n));
    }
    i += n;
  }
  return out;
}

std::span<const Profile> profiles() { return generated::kProfiles; }

const Profile* find_profile(std::string_view ghidra_version) {
  const auto wanted = Version::parse(ghidra_version);
  if (!wanted) return nullptr;
  const Profile* same_minor = nullptr;
  for (const Profile& p : profiles()) {
    const auto v = Version::parse(p.ghidra_version);
    if (!v) continue;
    if (*v == *wanted && v->components == wanted->components) return &p;
    // A major.minor profile covers that release's patch versions.
    if (v->components == 2 && v->major == wanted->major && v->minor == wanted->minor) same_minor = &p;
  }
  return same_minor;
}

const Profile& minimum_profile() { return profiles().front(); }
const Profile& newest_profile() { return profiles().back(); }

}  // namespace geryon::compat
