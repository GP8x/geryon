#pragma once

// The image a data item holds (in place of Ghidra's ResourceActionsPlugin): PNG and GIF images as
// Qt reads them; a Bitmap or Icon resource given the BMP file header or ICO directory Qt expects.

#include <QImage>
#include <QString>

#include <cstdint>
#include <filesystem>
#include <optional>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::ui {

struct DataImage {
  program::Address address;        ///< the data item's
  QString kind;                    ///< PNG, GIF, Bitmap or Icon
  std::vector<std::uint8_t> bytes;  ///< the item's own
  QImage image;
};

/// The image of the defined data holding `a`, if it's a PngDataType, GifDataType,
/// BitmapResourceDataType or IconResourceDataType item whose bytes decode.
[[nodiscard]] std::optional<DataImage> data_image(const listing::ListingModel& model, program::Address a);

/// Save Image As: PNG, JPG or BMP by the file's extension; a GIF saved as .gif keeps its own bytes
/// (Qt writes no GIF), as does any image saved to its own format's extension.
[[nodiscard]] Result<void> save_image(const DataImage& image, const std::filesystem::path& file);

}  // namespace geryon::ui
