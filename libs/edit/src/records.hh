#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "geryon/db/database.hh"
#include "geryon/program/address.hh"
#include "geryon/program/symbols.hh"

namespace geryon::edit::detail {

using db::FieldKind;
using db::Value;

constexpr std::string_view kSymbols = "Symbols";
constexpr std::string_view kLabelHistory = "Label History";
constexpr std::string_view kComments = "Comments";
constexpr std::string_view kCommentHistory = "Comment History";
constexpr std::string_view kBookmarkTypes = "Bookmark Types";
constexpr std::string_view kAddressMap = "ADDRESS MAP";
constexpr std::string_view kThunkFunctions = "Thunk Functions";
constexpr std::string_view kToRefs = "TO REFS";

// The Symbols table, V5.
enum SymbolColumn : std::size_t {
  kName,
  kAddress,
  kParent,
  kType,
  kFlags,
  kHash,
  kPrimary,
  kDataType,
  kVariableOffset,
  kOriginalName,
  kProgramAddress,
  kComment,
  kLibraryPath,
  kLibraryOrdinal,
};

constexpr int kSourceLowBits = 0x3;
constexpr int kSourceHighBit = 0x8;

constexpr std::int64_t kGlobalNamespace = 0;
constexpr std::int64_t kNoAddress = -1;  // AddressMap.INVALID_ADDRESS_KEY
constexpr std::size_t kMaxNameLength = 2000;

// LabelHistory.
constexpr int kHistoryAdd = 0;
constexpr int kHistoryRemove = 1;
constexpr int kHistoryRename = 2;

constexpr int kBookmarkTypeOffset = 48;  // BookmarkDBAdapterV3.TYPE_ID_OFFSET
constexpr int kBookmarkAddress = 0;
constexpr int kBookmarkCategory = 1;
constexpr int kBookmarkComment = 2;

inline Value long_value(std::int64_t v) {
  Value out;
  out.kind = FieldKind::Long;
  out.integer = v;
  return out;
}

inline Value null_of(FieldKind kind) {
  Value out;
  out.kind = kind;
  out.null = true;
  return out;
}

inline Value string_value(std::string_view s) {
  Value out;
  out.kind = FieldKind::String;
  out.bytes = std::string(s);
  return out;
}

constexpr int kPinnedFlag = 0x4;  // SymbolDatabaseAdapter: anchored to its address

inline Value int_value(std::int32_t v) {
  Value out;
  out.kind = FieldKind::Int;
  out.integer = v;
  return out;
}

inline Value byte_value(std::int32_t v) {
  Value out;
  out.kind = FieldKind::Byte;
  out.integer = static_cast<std::int8_t>(v);
  return out;
}

inline Value short_value(std::int32_t v) {
  Value out;
  out.kind = FieldKind::Short;
  out.integer = static_cast<std::int16_t>(v);
  return out;
}

inline Value boolean_value(bool v) {
  Value out;
  out.kind = FieldKind::Boolean;
  out.integer = v ? 1 : 0;
  return out;
}

inline Value binary_value(std::string bytes) {
  Value out;
  out.kind = FieldKind::Binary;
  out.bytes = std::move(bytes);
  return out;
}

}  // namespace geryon::edit::detail
