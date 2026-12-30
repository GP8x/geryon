#pragma once

// The listing as it shows, on PDF pages: drawn by the listing's own painter, a code unit
// at a time, so a whole program streams to the file.

#include <QFont>
#include <QString>

#include <functional>
#include <optional>

#include "geryon/export/export.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::ui {

struct ListingPdf {
  QString title;
  QFont font;                   ///< the listing's family; its size is chosen to fit the page's width
  QString page = QStringLiteral("A4");  ///< A4, Letter, A3, Legal
  bool landscape = true;
  exporting::Palette palette;   ///< the colors, and the page's background
};

/// Writes `within` (or everything) of the listing to `path`, beside it first and renamed into
/// place. What went wrong, or nothing; `progress` told how far, 0 to 1, and false stops it.
[[nodiscard]] QString write_listing_pdf(listing::ListingModel& model, const std::optional<program::AddressSet>& within, const QString& path, const ListingPdf& options,
                                        const std::function<bool(double)>& progress, int* pages = nullptr);

}  // namespace geryon::ui
