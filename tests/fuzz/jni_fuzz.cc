// libFuzzer harness for the JNI helper's readers (libs/formats jni.hh): the input is a DEX file and
// a class file at once (what each reader makes of the same bytes), and the first line of it a
// `Java_` name and a method descriptor as they'd be decoded. Seed it with the corpus's jni samples:
// bin/jni/dex/hand/natives.dex and the classes in bin/jni/jar/O2s/natives.jar.

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "geryon/formats/jni.hh"

namespace jni = geryon::formats::jni;

namespace {

std::size_t seen = 0;

void count(const geryon::Result<std::vector<jni::Declared>>& found) {
  if (!found) return;
  for (const jni::Declared& d : *found) {
    seen += d.class_name.size() + d.method.size() + d.descriptor.size();
    // What the reader gives is what the analyzer parses next.
    if (const auto m = jni::parse_descriptor(d.descriptor)) seen += m->parameters.size();
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  const std::span<const std::byte> bytes(reinterpret_cast<const std::byte*>(data), size);
  count(jni::dex_natives(bytes));
  count(jni::class_natives(bytes));
  const std::string_view text(reinterpret_cast<const char*>(data), size);
  const std::string_view line = text.substr(0, text.find('\n'));
  if (const auto n = jni::demangle(line)) {
    seen += n->class_name.size() + n->method.size();
    if (n->arguments) {
      if (const auto m = jni::parse_descriptor(*n->arguments, true)) seen += m->parameters.size();
    }
  }
  if (const auto m = jni::parse_descriptor(line)) seen += m->parameters.size() + (m->result ? 1 : 0);
  return 0;
}
