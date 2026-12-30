// libFuzzer harness for Edit Value's encoder: a value's text, as a person types it
// into the box or a script passes it, read as a built-in type reads its own representation, over
// memory, settings and lengths the input picks.
//
// Byte 0 picks the type, byte 1 the settings, byte 2 the data's length, byte 3 how many of the
// next bytes are the memory under it; the rest is the text.

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "geryon/program/data.hh"

using namespace geryon;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 4) return 0;
  struct Type {
    const char* name;
    int length;  ///< 0: the data's
  };
  static constexpr Type kTypes[] = {{"byte", 1},  {"sbyte", 1},  {"word", 2},        {"dword", 4},     {"sdword", 4},           {"qword", 8},
                                    {"int3", 3},  {"uint16", 16}, {"bool", 1},       {"char", 1},      {"wchar16", 2},          {"wchar32", 4},
                                    {"float", 4}, {"double", 8},  {"float10", 10},   {"string", 0},    {"TerminatedCString", 0}, {"unicode", 0},
                                    {"unicode32", 0}, {"TerminatedUnicode", 0}, {"PascalString255", 0}, {"PascalString", 0}, {"PascalUnicode", 0}, {"string-utf8", 0}};
  const Type& t = kTypes[data[0] % (sizeof kTypes / sizeof kTypes[0])];
  const std::uint8_t s = data[1];
  std::map<std::string, program::DataSettings::Value, std::less<>> settings;
  if ((s & 0x07) != 0) settings["format"] = {static_cast<std::int64_t>((s & 0x07) - 1), {}};
  if ((s & 0x18) != 0) settings["endian"] = {static_cast<std::int64_t>((s >> 3) & 0x03), {}};
  static constexpr const char* kCharsets[] = {"US-ASCII", "UTF-8", "UTF-16", "UTF-32", "UTF-16BE", "ISO-8859-1", "windows-1252"};
  if ((s & 0x20) != 0) settings["charset"] = {{}, kCharsets[(s >> 6) % 7]};
  const int length = t.length != 0 ? t.length : 1 + data[2] % 64;
  const std::size_t memory = std::min<std::size_t>(data[3], size - 4);
  const std::vector<std::uint8_t> bytes(data + 4, data + 4 + memory);
  const std::string text(reinterpret_cast<const char*>(data) + 4 + memory, size - 4 - memory);
  (void)program::encode_value_bytes(t.name, t.length != 0 ? t.length : -1, length, settings, bytes, (s & 0x80) != 0, 1, text);
  return 0;
}
