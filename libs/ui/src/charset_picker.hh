#pragma once

// The charset pickers: some bytes read in each charset, side by side, the most readable first
// (search::rank_charsets), to choose one (a string's Charset setting, Choose Charset) or several
// (the Strings panel's charsets). Geryon's own: Ghidra's Charsets dialog lists only what each
// charset can encode.

#include <QString>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "geryon/program/address.hh"
#include "geryon/search/charset_rank.hh"

class QWidget;

namespace geryon::listing {
class ListingModel;
}

namespace geryon::ui {

/// The bytes the picker reads at `at`: the string or data item that starts there whole (up to
/// 4096 bytes), else strings.charset_picker.bytes of them (`fallback`), as far as memory is
/// initialized. `length` given (a found string's) bounds them instead.
[[nodiscard]] std::vector<std::uint8_t> charset_preview_bytes(const listing::ListingModel& model, program::Address at, std::optional<int> length,
                                                              std::int64_t fallback);

/// "The 12 bytes at 00402010" for the picker's heading.
[[nodiscard]] QString charset_preview_what(std::size_t count, program::Address at);

/// A quick pick of charsets: `bytes` read in each, the most readable first, `now` lit and
/// marked in use; the charset chosen, or none.
[[nodiscard]] std::optional<std::string> pick_charset(QWidget* parent, std::span<const std::uint8_t> bytes, bool big_endian, const QString& title,
                                                      const std::string& now);

/// Which charsets to search for strings in: a card over `parent` listing `bytes` (from `at`) read
/// in each of `charsets`, the most readable first, each with its reading and score, filtered as
/// you type, those in `now` ticked. Its button counts the ticks ("Use 3 charsets") and waits
/// while none is. Those ticked, the most readable first, or none for Cancel.
[[nodiscard]] std::optional<std::vector<std::string>> pick_charsets(QWidget* parent, std::span<const std::uint8_t> bytes, bool big_endian, program::Address at,
                                                                    const std::vector<std::string>& charsets, const std::vector<std::string>& now);

}  // namespace geryon::ui
