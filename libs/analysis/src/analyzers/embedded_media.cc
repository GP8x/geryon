// EmbeddedMediaAnalyzer, and the media data types' getLength(buf, max): where each one ends.

#include <algorithm>
#include <array>
#include <cstring>
#include <span>

#include "analyzers.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;

/// A view of memory from an address, as MemBuffer gives it.
class Bytes {
 public:
  Bytes(listing::ListingModel& model, Address start) : model_(model), start_(start) {}
  [[nodiscard]] std::optional<std::uint8_t> at(std::uint64_t offset) {
    const auto b = model_.bytes(Address{start_.space, start_.offset + offset}, 1);
    return b.empty() ? std::nullopt : std::optional(b[0]);
  }
  [[nodiscard]] std::optional<std::uint32_t> big32(std::uint64_t offset) { return integer(offset, 4, true); }
  [[nodiscard]] std::optional<std::uint32_t> big16(std::uint64_t offset) { return integer(offset, 2, true); }
  [[nodiscard]] std::optional<std::uint32_t> native32(std::uint64_t offset) { return integer(offset, 4, model_.program().big_endian()); }

 private:
  [[nodiscard]] std::optional<std::uint32_t> integer(std::uint64_t offset, int size, bool big) {
    const auto b = model_.bytes(Address{start_.space, start_.offset + offset}, size);
    if (static_cast<int>(b.size()) != size) return std::nullopt;
    std::uint32_t out = 0;
    for (int i = 0; i < size; ++i) out |= std::uint32_t{b[static_cast<std::size_t>(i)]} << ((big ? size - 1 - i : i) * 8);
    return out;
  }
  listing::ListingModel& model_;
  Address start_;
};

std::uint32_t crc32(std::span<const std::uint8_t> data, std::uint32_t crc = 0xffffffff) {
  for (const std::uint8_t byte : data) {
    crc ^= byte;
    for (int i = 0; i < 8; ++i) crc = (crc >> 1) ^ (0xedb88320 & (0 - (crc & 1)));
  }
  return crc;
}

// GIFResource.
int gif_length(Bytes& b) {
  std::uint64_t at = 10;
  const auto read = [&]() -> std::optional<std::uint8_t> { return b.at(at++); };
  const auto flags = read();
  if (!flags) return -1;
  at += 2;
  if ((*flags & 0x80) != 0) at += 3ULL * (2ULL << (*flags & 7));
  const auto skip_blocks = [&]() {
    for (auto size = read(); size; size = read()) {
      if (*size == 0) return true;
      at += *size;
    }
    return false;
  };
  for (auto control = read(); control && *control != 0x3b; control = read()) {
    if (*control == 0x2c) {
      at += 8;
      const auto local = read();
      if (!local) return -1;
      if ((*local & 0x80) != 0) at += 3ULL * (2ULL << (*local & 7));
      ++at;
      if (!skip_blocks()) return -1;
    } else if (*control == 0x21) {
      ++at;
      if (!skip_blocks()) return -1;
    } else {
      return -1;
    }
  }
  return b.at(at - 1) == std::optional<std::uint8_t>(0x3b) ? static_cast<int>(at) : -1;
}

// PngResource.
int png_length(listing::ListingModel& model, Address start, Bytes& b) {
  constexpr std::uint32_t kMaxChunk = 10 * 1024 * 1024;
  std::uint64_t at = 8;
  for (;;) {
    const auto length = b.big32(at);
    if (!length || *length > kMaxChunk) return -1;
    const auto chunk = model.bytes(Address{start.space, start.offset + at + 4}, static_cast<int>(*length) + 4);
    if (chunk.size() != *length + 4) return -1;
    const auto stored = b.big32(at + 8 + *length);
    if (!stored || ~crc32(chunk) != *stored) return -1;
    at += 12ULL + *length;
    if (std::memcmp(chunk.data(), "IEND", 4) == 0) return static_cast<int>(at);
  }
}

// What ImageIO reads of a JPEG: its segments, to the end-of-image marker.
int jpeg_length(Bytes& b) {
  std::uint64_t at = 2;
  for (;;) {
    if (b.at(at) != std::optional<std::uint8_t>(0xff)) return -1;
    auto marker = b.at(at + 1);
    while (marker == std::optional<std::uint8_t>(0xff)) marker = b.at(++at + 1);
    if (!marker) return -1;
    at += 2;
    if (*marker == 0xd9) return static_cast<int>(at);
    if (*marker == 0x01 || (*marker >= 0xd0 && *marker <= 0xd8)) continue;
    const auto length = b.big16(at);
    if (!length || *length < 2) return -1;
    at += *length;
    if (*marker != 0xda) continue;
    // Entropy-coded data, up to the next marker that isn't part of it.
    for (;;) {
      const auto byte = b.at(at);
      if (!byte) return -1;
      if (*byte != 0xff) {
        ++at;
        continue;
      }
      const auto next = b.at(at + 1);
      if (!next) return -1;
      if (*next == 0 || (*next >= 0xd0 && *next <= 0xd7)) {
        at += 2;
        continue;
      }
      break;
    }
  }
}

// MIDIDataType.
int midi_length(Bytes& b) {
  if (b.big32(4) != std::optional<std::uint32_t>(6)) return -1;
  const auto tracks = b.big16(10);
  if (!tracks) return -1;
  std::int64_t computed = 14;
  for (std::uint32_t i = 0; i < *tracks; ++i) {
    const auto length = b.big32(static_cast<std::uint64_t>(computed) + 4);
    if (!length) return -1;
    computed += 8LL + *length;
    if (computed > 0x7fffffff) return -1;
  }
  return b.at(static_cast<std::uint64_t>(computed) - 1) ? static_cast<int>(computed) : -1;
}

struct Media {
  std::string_view label, type;
  std::vector<std::uint8_t> bits, mask;
};

const std::vector<Media>& media() {
  const auto full = [](std::string_view text) { return std::vector<std::uint8_t>(text.begin(), text.end()); };
  const auto mask_of = [](std::string_view pattern) {
    std::vector<std::uint8_t> out;
    for (const char c : pattern) out.push_back(c == '.' ? 0 : 0xff);
    return out;
  };
  // A dot in a pattern is a byte that can be anything.
  static const std::vector<Media> kMedia = {
      {"GIF 87", "GIF-Image", full("GIF87a"), mask_of("xxxxxx")},
      {"GIF 89", "GIF-Image", full("GIF89a"), mask_of("xxxxxx")},
      {"PNG", "PNG-Image", {0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, 0x49, 0x48, 0x44, 0x52}, mask_of("xxxxxxxxxxxxxxxx")},
      {"JPEG", "JPEG-Image", {0xff, 0xd8, 0, 0, 0, 0, 'J', 'F', 'I', 'F'}, mask_of("xx....xxxx")},
      {"WAVE", "WAVE-Sound", full(std::string_view("RIFF\0\0\0\0WAVEfmt", 15)), mask_of("xxxx....xxxxxxx")},
      {"MIDI", "MIDI-Score", full(std::string_view("MThd\0\0\0\0\0\0\0\0\0\0MTrk", 18)), mask_of("xxxx..........xxxx")},
      {"AU", "AU-Sound", full(".snd"), mask_of("xxxx")},
      {"AIFF", "AIFF-Sound", full(std::string_view("FORM\0\0\0\0AIFF", 12)), mask_of("xxxx....xxxx")},
      {"AIFC", "AIFF-Sound", full(std::string_view("FORM\0\0\0\0AIFC", 12)), mask_of("xxxx....xxxx")},
  };
  return kMedia;
}

int media_length(listing::ListingModel& model, Address at, const Media& m) {
  Bytes b(model, at);
  const auto native = [&](std::uint64_t offset, std::int64_t add) -> int {
    const auto value = b.native32(offset);
    if (!value) return -1;
    return static_cast<int>(static_cast<std::int64_t>(static_cast<std::int32_t>(*value)) + add);
  };
  if (m.type == "GIF-Image") return gif_length(b);
  if (m.type == "PNG-Image") return png_length(model, at, b);
  if (m.type == "JPEG-Image") return jpeg_length(b);
  if (m.type == "WAVE-Sound") return native(4, 8);
  if (m.type == "MIDI-Score") return midi_length(b);
  if (m.type == "AU-Sound") {
    const auto offset = b.big32(4), size = b.big32(8);
    return offset && size ? static_cast<int>(*offset + *size) : -1;
  }
  const auto size = b.native32(4);
  return size && static_cast<std::int32_t>(*size) > 0 ? static_cast<int>(*size + 8) : -1;
}

class EmbeddedMedia final : public Analyzer {
 public:
  EmbeddedMedia() : Analyzer("Embedded Media", "Finds embedded media data types (e.g., png, gif, jpeg, wav)", AnalyzerType::Byte) {
    set_default_enabled(true);
    set_priority(priority::kBlock);
    set_one_time();
    add_option({"Create Analysis Bookmarks", true, "If checked, an analysis bookmark will be created at each location where embedded media data is identified."});
  }

  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet& set) override {
    listing::ListingModel& model = manager.model();
    const program::Program& p = manager.program();
    std::array<bool, 256> first{};
    for (const Media& m : media()) first[m.bits[0]] = true;
    bool found = false;
    for (const program::MemoryBlock& block : p.blocks()) {
      if (!block.initialized() || !block.start.space->is_loaded()) continue;
      std::vector<std::byte> bytes(block.length);
      if (!p.read_block(block, 0, bytes)) continue;
      for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (!first[std::to_integer<std::uint8_t>(bytes[i])]) continue;
        const Address at{block.start.space, block.start.offset + i};
        if (!set.contains(at)) continue;
        for (const Media& m : media()) {
          if (bytes.size() - i < m.bits.size()) continue;
          bool match = true;
          for (std::size_t k = 0; match && k < m.bits.size(); ++k) match = (std::to_integer<std::uint8_t>(bytes[i + k]) & m.mask[k]) == m.bits[k];
          if (!match) continue;
          auto made = apply(manager, model, at, m);
          if (!made) return std::unexpected(made.error());
          found = found || *made;
        }
      }
    }
    return found;
  }

 private:
  // The match action and CreateDataCmd, which wants room for all of it.
  Result<bool> apply(Manager& manager, listing::ListingModel& model, Address at, const Media& m) {
    if (model.defined_unit(at)) return false;
    const int length = media_length(model, at, m);
    if (length <= 0) return false;
    const Address last{at.space, at.offset + static_cast<std::uint64_t>(length) - 1};
    if (manager.program().block_at(last) == nullptr || !model.defined_units(at, last).empty()) return false;
    auto type = manager.editor().builtin_type(m.type);
    if (!type) return std::unexpected(type.error());
    const bool bookmarks = option_bool("Create Analysis Bookmarks");
    auto r = manager.step("Embedded Media", [&]() -> Result<void> {
      if (auto made = manager.editor().create_data(at, *type, model, false, length); !made) return made;
      if (!bookmarks) return {};
      return manager.editor().set_bookmark(at, "Analysis", "Embedded Media", "Found " + std::string(m.label) + " Embedded Media");
    });
    return r ? Result<bool>(true) : Result<bool>(false);
  }
};

}  // namespace

void add_media_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<EmbeddedMedia>()); }

}  // namespace geryon::analysis
