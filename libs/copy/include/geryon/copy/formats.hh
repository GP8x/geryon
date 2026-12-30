#pragma once

// Copy As: what the clipboard can be given from a program, by format. Ghidra's Copy Special
// formats keep its text exactly (ByteCopier, CodeBrowserClipboardProvider); the rest are Geryon's.
// And what pasted text holds: bytes, in any of the byte formats.

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/program/address.hh"
#include "geryon/program/address_set.hh"

namespace geryon::listing {
class ListingModel;
}

namespace geryon::copy {

/// What a format is made from: the bytes, the addresses, or the code units.
enum class Takes { Bytes, Addresses, CodeUnits };

struct Format {
  std::string_view id;     ///< "bytes", "python_bytes", "yara" …: copy.as.<id> in the window
  std::string_view name;   ///< "Byte String"
  std::string_view group;  ///< "Bytes", "Addresses", "Code"
  Takes takes = Takes::Bytes;
  bool ghidra = false;     ///< one of Copy Special's, its text as Ghidra's
};

[[nodiscard]] const std::vector<Format>& formats();
[[nodiscard]] const Format* format(std::string_view id);

struct What {
  /// The selection; empty for the cursor's code unit (bytes, code) or the cursor (addresses).
  program::AddressSet selection;
  program::Address cursor;
  std::size_t max_bytes = 16 * 1024 * 1024;
  /// The YARA and pattern formats' masks: operands, scalars, addresses, data.
  std::vector<std::string> mask = {"addresses"};
  /// The Local GhidraURL's: the project's folder and name, and the program's path in it.
  std::string project_dir, project_name, program_path;
};

/// A format's text for what's chosen.
[[nodiscard]] Result<std::string> copy_as(listing::ListingModel& model, std::string_view id, const What& what);

/// The bytes pasted text holds, in any byte format above (hex with or without spaces, 0x lists in
/// brackets or braces, b'\x41' and "\x41" strings, Go, Java and C# arrays); none for text that
/// isn't bytes.
[[nodiscard]] std::optional<std::vector<std::byte>> parse_bytes(std::string_view text);

}  // namespace geryon::copy
