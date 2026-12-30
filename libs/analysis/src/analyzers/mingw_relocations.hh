#pragma once

// MinGW Relocations' arithmetic on bytes and addresses, apart from the program it reads.

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace geryon::analysis::mingw {

/// MinGWPseudoRelocList.findUnlabledType1PseudoRelocList on a block of `length` bytes: `bytes`
/// from its start, as far as memory can be read on from there (past its end too, where a match
/// may run on). The last "GCC:" string starting in the block, ASCII to its zero; the first
/// 00 00 00 00 00 00 00 00 01 00 00 00 (ld's v2 header) starting from that zero; the items after
/// it, 12 bytes each, to four zero bytes, each item's first dword an image base offset into memory
/// (`valid_ibo32`, by offset); and zeros from past the string's zero, as many as there are bytes
/// from the zero to the header (Java's count, which takes in the header's first). The list's start
/// and end, as offsets.
[[nodiscard]] std::optional<std::pair<std::uint64_t, std::uint64_t>> find_unlabeled_list(std::span<const std::uint8_t> bytes, std::uint64_t length,
                                                                                         const std::function<bool(std::uint64_t)>& valid_ibo32);

/// MinGWPseudoRelocationHandler.allocateBlock's place for `size` bytes, given the memory in the
/// space as (first, last) ranges in order: the first multiple of 0x10000000 below 4 GiB that no
/// memory holds and from which the next memory is more than `size` bytes on (exactly `size` isn't
/// enough), or that has no memory after it. None where there's no such place.
[[nodiscard]] std::optional<std::uint64_t> external_block_start(const std::vector<std::pair<std::uint64_t, std::uint64_t>>& ranges, std::int64_t size);

/// ElfRelocationHandler.warnExternalOffsetRelocation's adjustment: "+0x8", "-0x4" (Long.toHexString
/// of its magnitude, so Long.MIN_VALUE's is "-0x8000000000000000").
[[nodiscard]] std::string adjustment_text(std::int64_t adjustment);

/// The value a v2 relocation of `bits` writes over `old` (the target's bytes read as that size),
/// `offset` added in Java's long arithmetic and cut back to the size; none for a size it doesn't
/// apply (8, 16, 32 and 64 only).
[[nodiscard]] std::optional<std::uint64_t> relocated_value(int bits, std::uint64_t old, std::int64_t offset);

/// The addend relocateV2 reports for a target holding `old`: on a 32-bit program its 32-bit
/// targets' value less the import table entry's offset, in int arithmetic; on a 64-bit one its
/// 64-bit targets'; 0 otherwise.
[[nodiscard]] std::int64_t v2_addend(int bits, int pointer_size, std::uint64_t old, std::uint64_t entry);

}  // namespace geryon::analysis::mingw
