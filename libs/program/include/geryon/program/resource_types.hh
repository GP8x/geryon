#pragma once

// The PE resource data types (and the Rich table's) Ghidra lays out from the bytes where they're
// made: their lengths, and the dynamic ones' components, as getLength and getAllComponents read them.

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "geryon/program/data.hh"
#include "geryon/program/dynamic_types.hh"

namespace geryon::program {

/// PngDataType.getLength (PngResource): the signature and every chunk, each CRC checked, to IEND.
[[nodiscard]] std::optional<std::int64_t> png_length(const ByteAt& byte_at);
/// GifDataType.getLength (GIFResource): the header, color table and blocks, to the trailer.
[[nodiscard]] std::optional<std::int64_t> gif_length(const ByteAt& byte_at);
/// WAVEDataType.getLength: "RIFF", "WAVEfmt", and the RIFF size plus its header.
[[nodiscard]] std::optional<std::int64_t> wave_length(const ByteAt& byte_at, bool big_endian);
/// MIDIDataType.getLength: the header chunk and as many chunks as it takes to see its tracks.
[[nodiscard]] std::optional<std::int64_t> midi_length(const ByteAt& byte_at);

/// BitmapResourceDataType's and IconResourceDataType's components: the header, color map, image
/// data and (an icon's) mask. None where BitmapResource refuses the bytes or decoding them fails.
[[nodiscard]] std::optional<std::vector<DynamicComponent>> bitmap_components(const ByteAt& byte_at, bool icon, bool big_endian);
/// GroupIconResourceDataType's: GRPICONDIR and its GRPICONDIRENTRYs.
[[nodiscard]] std::optional<std::vector<DynamicComponent>> group_icon_components(const ByteAt& byte_at, bool big_endian);
/// MenuResourceDataType's: the header, then each item's option, id and string. None where the
/// header isn't a menu's, or Java's walk would throw.
[[nodiscard]] std::optional<std::vector<DynamicComponent>> menu_components(const ByteAt& byte_at, bool big_endian);
/// DialogResourceDataType's: DLGTEMPLATE(EX), its menu, class, title and font, then each item
/// (aligned to 4 from `address`, where the data is) with its class, title and creation data.
[[nodiscard]] std::optional<std::vector<DynamicComponent>> dialog_components(const ByteAt& byte_at, std::uint64_t address, bool big_endian);

/// A layout that can end in a Java RuntimeException: `thrown` is its message (which PeUtils.createData
/// logs), and components none where getAllComponents returns null.
struct DynamicLayout {
  std::optional<std::vector<DynamicComponent>> components;
  std::optional<std::string> thrown;
};
/// WEVTResourceDataType's (a WEVT_TEMPLATE resource): the CRIM header, the event provider
/// descriptors, the first provider, and each of its elements (keywords, levels, maps, channels,
/// events, opcodes, tasks, templates) where its offset says, with padding up to it. What there is
/// where memory runs out; none for an element it doesn't know. `address` is where the data is and
/// `space_max` its space's last offset, for the addresses Java formats into comments.
[[nodiscard]] DynamicLayout wevt_components(const ByteAt& byte_at, std::uint64_t address, std::uint64_t space_max, bool big_endian);
/// MUIResourceDataType's: FILEMUIINFO, then MUIDATA's names and ids by the header's sizes, each
/// aligned to 8 from `address`.
[[nodiscard]] DynamicLayout mui_components(const ByteAt& byte_at, std::uint64_t address, std::uint64_t space_max, bool big_endian);

/// PERichTableDataType's (IMAGE_RICH_HEADER): "DanS", three padding dwords, a record per entry
/// RichTable finds, the signature and the mask. The records are none when the table isn't valid.
[[nodiscard]] std::vector<DynamicComponent> rich_table_components(const ByteAt& byte_at, bool big_endian);

/// A dynamic data type's length: its last component's end; none for none.
[[nodiscard]] std::optional<std::int64_t> components_length(const std::optional<std::vector<DynamicComponent>>& components);

}  // namespace geryon::program
