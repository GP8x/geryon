// libFuzzer harness for the search query readers, text a person or a script types: the Bytes mode's
// patterns in each format (search::parse), the Scalars mode's values and ranges, the Text mode's
// and Replace's patterns (globs and PCRE2 regular expressions, matched and replaced over the
// rest of the input), and the .1337 patch files Patches > Apply reads.
//
// The first byte picks the reader and its options; the rest is the text.

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "geryon/changeset/patches.hh"
#include "geryon/search/bytes.hh"
#include "geryon/search/scalars.hh"
#include "geryon/search/text.hh"

using namespace geryon;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) return 0;
  const std::uint8_t choice = data[0];
  const std::string text(reinterpret_cast<const char*>(data) + 1, size - 1);
  switch (choice % 4) {
    case 0: {
      search::ByteQuery q;
      q.format = static_cast<search::ByteFormat>((choice >> 2) % 7);
      q.text = text;
      static constexpr int kSizes[] = {1, 2, 3, 4, 8, 16};
      q.size = kSizes[(choice >> 5) % 6];
      q.is_signed = (choice & 0x80) != 0;
      q.escapes = (choice & 0x40) != 0;
      q.case_sensitive = (choice & 0x20) != 0;
      static constexpr const char* kCharsets[] = {"US-ASCII", "UTF-8", "UTF-16", "UTF-32LE", "ISO-8859-1"};
      q.charset = kCharsets[(choice >> 3) % 5];
      if (auto p = search::parse(q, (choice & 0x10) != 0)) (void)search::match_value(q, std::span<const std::uint8_t>(data, size), false);
      break;
    }
    case 1: (void)search::parse_scalars(text); break;
    case 2: {
      // The pattern up to the first newline, matched and replaced over what follows.
      const std::size_t cut = text.find('\n');
      const std::string_view pattern = std::string_view(text).substr(0, cut);
      const std::string_view subject = cut == std::string::npos ? std::string_view() : std::string_view(text).substr(cut + 1);
      auto made = search::TextPattern::make(pattern, static_cast<search::TextMatch>((choice >> 2) % 5), (choice & 0x40) != 0, (choice & 0x80) != 0);
      if (made) {
        std::size_t from = 0;
        for (int i = 0; i < 64 && from <= subject.size(); ++i) {
          const auto hit = made->find(subject, from);
          if (!hit) break;
          from = hit->first + std::max<std::size_t>(hit->second, 1);
        }
        (void)made->replace_all(subject, "<$1${x}$$>", (choice & 0x20) != 0);
      }
      break;
    }
    default: (void)changeset::read_1337(text); break;
  }
  return 0;
}
