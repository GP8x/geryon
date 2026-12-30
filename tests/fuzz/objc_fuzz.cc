// libFuzzer harness for the Objective-C type metadata readers (libs/formats/objc, the Objective-C
// analyzers'): the input is a program's memory, split into blocks named as the readers look for
// them, with an uninitialized block after; each record read is walked. What Java throws on the
// way (IOException, its StackOverflowError, Address.add's overflow) is an answer, not a failure.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/objc/objc.hh"

using namespace geryon::formats;

namespace {

/// Initialized blocks back to back from `base`, and one uninitialized block after them.
class Memory final : public objc::Memory {
 public:
  Memory(std::uint64_t base, std::vector<std::uint8_t> bytes, std::uint64_t uninitialized) : base_(base), bytes_(std::move(bytes)), uninit_(uninitialized) {}
  [[nodiscard]] bool contains(std::uint64_t offset) const override { return offset >= base_ && offset - base_ < bytes_.size() + uninit_; }
  [[nodiscard]] std::vector<std::uint8_t> bytes(std::uint64_t offset, std::size_t length) const override {
    if (offset < base_ || offset - base_ >= bytes_.size()) throw IoError("Unable to read bytes");
    const std::size_t at = static_cast<std::size_t>(offset - base_);
    const std::size_t n = std::min(length, bytes_.size() - at);
    return {bytes_.begin() + static_cast<std::ptrdiff_t>(at), bytes_.begin() + static_cast<std::ptrdiff_t>(at + n)};
  }
  [[nodiscard]] std::optional<std::uint64_t> max_offset() const override {
    if (bytes_.size() + uninit_ == 0) return std::nullopt;
    return base_ + bytes_.size() + uninit_ - 1;
  }

 private:
  std::uint64_t base_;
  std::vector<std::uint8_t> bytes_;
  std::uint64_t uninit_;
};

constexpr std::array<const char*, 12> kObjc2 = {"__objc_classlist", "__objc_catlist", "__objc_protolist", "__objc_msgrefs", "__objc_imageinfo",
                                                "__objc_selrefs", "__objc_classrefs", "__objc_const", "__objc_data", "__objc_methname",
                                                "__objc_opt_ro", "__objc_superrefs"};
constexpr std::array<const char*, 4> kObjc1 = {"__module_info", "__protocol", "__cstring", "__class"};

std::size_t walk(const objc::MethodList& l) { return l.methods.size(); }
std::size_t walk(const objc::ProtocolList& l, int depth);
std::size_t walk(const objc::Protocol& p, int depth) {
  std::size_t n = p.name ? p.name->size() : 0;
  if (p.protocols && depth < 64) n += walk(*p.protocols, depth + 1);
  for (const auto* l : {&p.instance_methods, &p.class_methods, &p.optional_instance_methods, &p.optional_class_methods}) {
    if (*l) n += walk(**l);
  }
  return n;
}
std::size_t walk(const objc::ProtocolList& l, int depth) {
  std::size_t n = 0;
  for (const objc::Protocol& p : l.protocols) n += walk(p, depth);
  return n;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size < 2) return 0;
  const std::uint8_t flags = data[0];
  const int pointer_size = (flags & 1) != 0 ? 4 : 8;
  const bool little = (flags & 2) == 0;
  const bool v1 = (flags & 4) != 0;
  const std::uint64_t base = (flags & 8) != 0 ? 0 : 0x1000;
  std::vector<std::uint8_t> bytes(data + 1, data + size);
  // The blocks: equal slices, named in turn.
  std::vector<objc::Block> blocks;
  const std::size_t count = v1 ? kObjc1.size() : kObjc2.size();
  const std::size_t slice = std::max<std::size_t>(1, bytes.size() / count);
  for (std::size_t i = 0; i < count && i * slice < bytes.size(); ++i) {
    const std::size_t length = i + 1 == count ? bytes.size() - i * slice : std::min(slice, bytes.size() - i * slice);
    blocks.push_back({v1 ? kObjc1[i] : kObjc2[i], base + i * slice, length});
  }
  blocks.push_back({"EXTERNAL", base + bytes.size(), 0x100});
  const Memory memory(base, std::move(bytes), 0x100);
  try {
    std::size_t seen = 0;
    if (v1) {
      const objc::v1::Objc1 md = objc::v1::parse_objc1(memory, little, pointer_size, (flags & 16) != 0, blocks);
      for (const objc::v1::Module& m : md.modules) {
        if (!m.symbol_table) continue;
        for (const objc::v1::Class& c : m.symbol_table->classes) seen += c.method_list.methods.size() + c.isa.method_list.methods.size() + c.name.size();
        seen += m.symbol_table->categories.size();
      }
      seen += md.protocols.size() + md.log.size();
    } else {
      const objc::Objc2 md = objc::parse_objc2(memory, little, pointer_size, blocks);
      for (const objc::Class* c : md.classes) {
        if (c->data && c->data->base_methods) seen += walk(*c->data->base_methods);
        if (c->data && c->data->base_protocols) seen += walk(*c->data->base_protocols, 0);
        if (c->isa != nullptr && c->isa->data) seen += c->isa->data->name ? c->isa->data->name->size() : 0;
      }
      for (const objc::Category& c : md.categories) seen += c.instance_methods ? walk(*c.instance_methods) : 0;
      for (const objc::Protocol& p : md.protocols) seen += walk(p, 0);
      seen += md.message_refs.size() + md.refs.size() + md.log.size() + md.class_index.size();
    }
    if (seen == static_cast<std::size_t>(-1)) return 1;
  } catch (const IoError&) {
  } catch (const objc::StackOverflow&) {
  } catch (const std::out_of_range&) {
  }
  return 0;
}
