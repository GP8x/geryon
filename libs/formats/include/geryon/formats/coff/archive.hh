#pragma once

// COFF and ar archives, as Ghidra's ghidra.app.util.bin.format.coff.archive reads them: the
// member headers, the first and second linker members and the long names member.

#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"

namespace geryon::formats::coff {

/// CoffException: an archive laid out wrong (what can't be read is an IoError).
class ArchiveError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

/// CoffArchiveMemberHeader.
struct ArchiveMember {
  std::string name;
  std::int64_t date = 0;  ///< milliseconds
  std::string user_id, group_id, mode;
  std::uint64_t size = 0;
  std::uint64_t payload_offset = 0;
  std::uint64_t header_offset = 0;

  /// isCOFF: neither a linker member ("/") nor the long names ("//").
  [[nodiscard]] bool is_coff() const { return name != "/" && name != "//"; }
};

/// FirstLinkerMember and SecondLinkerMember, as their toDataType lays them out: where each is,
/// its counts, and the length of each of its strings with its NUL.
struct LinkerMember {
  std::uint64_t offset = 0;
  std::int32_t members = 0;  ///< the second's numberOfMembers
  std::int32_t symbols = 0;
  std::vector<int> string_lengths;
};

/// CoffArchiveHeader.
struct ArchiveHeader {
  std::vector<ArchiveMember> members;
  bool first_linker = false, second_linker = false;
  std::optional<std::uint64_t> long_names;  ///< LongNamesMember's file offset
  bool is_ms = false;                       ///< all three of those
  std::optional<LinkerMember> first_linker_member, second_linker_member;
  /// LongNamesMember's strings' lengths, each with its terminator, up to the member's end.
  std::vector<int> long_name_lengths;
};

/// CoffArchiveHeader.isMatch: "!<arch>\n".
[[nodiscard]] bool is_archive(const ByteProvider& provider);

/// CoffArchiveHeader.read: none if it isn't an archive. Bad data past the third member ends the
/// list with a warning; before that it's an IoError.
[[nodiscard]] std::optional<ArchiveHeader> read_archive(const ByteProvider& provider,
                                                        const std::function<void(const std::string&)>& warn = {});

}  // namespace geryon::formats::coff
