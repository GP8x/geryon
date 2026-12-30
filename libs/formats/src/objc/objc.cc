// Objective-C 2's type metadata (Objc2TypeMetadata.parse and the Objc2* structures' constructors),
// LibObjcOptimization's objc_opt_t, and the reader over program memory they share with
// Objective-C 1's.

#include "geryon/formats/objc/objc.hh"

#include <type_traits>
#include <utility>

namespace geryon::formats::objc {

namespace {

/// How deep the readers recurse before Java's stack would be gone.
constexpr int kMaxDepth = 512;

std::string unsigned_text(std::uint64_t v) { return std::to_string(v); }

[[noreturn]] void eof(const std::string& message) { throw JavaIoError("java.io.EOFException", message); }

std::string hex(std::uint64_t v) {
  static constexpr char kDigits[] = "0123456789abcdef";
  std::string out;
  do {
    out.insert(out.begin(), kDigits[v & 15]);
    v >>= 4;
  } while (v != 0);
  return out;
}

}  // namespace

Reader::Reader(const Memory& memory, bool little_endian, std::uint64_t base) : memory_(&memory), little_(little_endian), base_(base) {
  // MemoryByteProvider: from the base address to the last address of memory in the space.
  if (const auto max = memory.max_offset()) {
    max_ = *max - base;
    empty_ = false;
  }
}

Reader Reader::clone(std::uint64_t index) const {
  Reader r = *this;
  r.index_ = index;
  return r;
}

bool Reader::valid(std::uint64_t index) const {
  if (empty_ || index > max_) return false;
  const std::uint64_t at = base_ + index;
  if (at < base_) return false;
  return memory_->contains(at);
}

std::vector<std::uint8_t> Reader::read(std::uint64_t index, std::uint64_t length) const {
  // MemoryByteProvider.ensureBounds.
  if (length > 0x7fffffffU) throw IoError("Unable to read more than Integer.MAX_VALUE bytes in one operation: " + unsigned_text(length));
  if (empty_ || index > max_) eof("Invalid index: " + unsigned_text(index));
  if (length != 0 && length - 1 > max_ - index) eof("Unable to read past EOF: " + unsigned_text(index) + ", " + std::to_string(length));
  const std::uint64_t at = base_ + index;
  if (at < base_) throw IoError("Invalid index: " + unsigned_text(index));
  std::vector<std::uint8_t> out = memory_->bytes(at, static_cast<std::size_t>(length));
  if (out.size() != length) throw IoError("Unable to read " + std::to_string(length) + " bytes at index " + unsigned_text(index));
  return out;
}

std::uint64_t Reader::value(std::uint64_t at, int length) const {
  const std::vector<std::uint8_t> b = read(at, static_cast<std::uint64_t>(length));
  std::uint64_t v = 0;
  for (int i = 0; i < length; ++i) v = (v << 8) | b[static_cast<std::size_t>(little_ ? length - 1 - i : i)];
  return v;
}

std::int16_t Reader::s16(std::uint64_t at) const { return static_cast<std::int16_t>(value(at, 2)); }
std::int32_t Reader::s32(std::uint64_t at) const { return static_cast<std::int32_t>(value(at, 4)); }
std::int64_t Reader::s64(std::uint64_t at) const { return static_cast<std::int64_t>(value(at, 8)); }

std::int16_t Reader::next_s16() {
  const std::int16_t v = s16(index_);
  index_ += 2;
  return v;
}

std::int32_t Reader::next_s32() {
  const std::int32_t v = s32(index_);
  index_ += 4;
  return v;
}

std::int64_t Reader::next_s64() {
  const std::int64_t v = s64(index_);
  index_ += 8;
  return v;
}

std::string Reader::ascii(std::uint64_t at) const {
  // readUntilNullTerm, a byte at a time, then US-ASCII's decoding.
  std::string out;
  for (std::uint64_t pos = at; pos >= at; ++pos) {
    std::uint8_t b = 0;
    try {
      b = read(pos, 1)[0];
    } catch (const IoError&) {
      if (out.empty()) eof("Attempted to read string at 0x" + hex(at));
      break;
    }
    if (b == 0) return out;
    if (b < 0x80) {
      out.push_back(static_cast<char>(b));
    } else {
      out += "\xEF\xBF\xBD";
    }
  }
  eof("Unterminated string at 0x" + hex(at));
}

std::uint64_t Reader::next_index(bool is32) { return is32 ? next_u32() : static_cast<std::uint64_t>(next_s64()); }

std::optional<std::string> Reader::next_string(bool is32) {
  const std::uint64_t index = next_index(is32);
  if (index == 0) return std::nullopt;
  return ascii(index);
}

namespace {

/// What the Objc2* constructors share: ObjcState's classIndexMap and libObjcOptimization.
class Objc2Reader {
 public:
  Objc2Reader(Objc2& out, int pointer_size) : out_(out), is32_(pointer_size == 4) {}

  /// new Objc2Class(program, state, reader): registered before anything's read, so a class that
  /// refers to itself finds itself. What can't be read is left out, and the reader stays where
  /// the failure left it.
  Class* read_class(Reader& r) {
    const Depth depth(*this);
    auto owned = std::make_unique<Class>();
    Class* c = owned.get();
    c->base = r.index();
    out_.class_index[c->base] = c;
    out_.classes_read.push_back(std::move(owned));
    try {
      c->isa = class_at(r);
      c->superclass = class_at(r);
      try {
        c->cache = r.next_index(is32_);  // Objc2Cache
      } catch (const IoError&) {
      }
      try {
        c->vtable = implementation(r, false);
      } catch (const IoError&) {
      }
      // readData: its own IOException ends the read, an Objc2ClassRW's goes on out.
      std::uint64_t index = 0;
      try {
        index = r.next_index(is32_);
      } catch (const IoError&) {
        return c;
      }
      // The Swift FAST_DATA_MASK.
      index &= is32_ ? ~std::uint64_t{3} : ~std::uint64_t{7};
      if (index != 0 && r.valid(index)) {
        const std::uint64_t original = r.index();
        r.set_index(index);
        c->data = class_rw(r);
        r.set_index(original);
      }
    } catch (const IoError&) {
      // A metaclass pointing to an uninitialized section, usually.
    }
    return c;
  }

  /// readISA and readSuperClass: one already read, or a new one where the index is valid.
  Class* class_at(Reader& r) {
    std::uint64_t index = 0;
    try {
      index = r.next_index(is32_);
    } catch (const IoError&) {
      return nullptr;
    }
    if (const auto it = out_.class_index.find(index); it != out_.class_index.end()) return it->second;
    if (index == 0 || !r.valid(index)) return nullptr;
    const std::uint64_t original = r.index();
    r.set_index(index);
    Class* c = read_class(r);
    r.set_index(original);
    return c;
  }

  /// Objc2Implementation: a small method's is relative to its own field.
  Implementation implementation(Reader& r, bool small) {
    Implementation imp;
    imp.base = r.index();
    imp.small = small;
    imp.imp = small ? imp.base + static_cast<std::uint64_t>(static_cast<std::int64_t>(r.next_s32())) : r.next_index(is32_);
    return imp;
  }

  ClassRW class_rw(Reader& r) {
    const Depth depth(*this);
    ClassRW rw;
    rw.base = r.index();
    if (is32_) {
      rw.flags = r.next_u32();
      rw.instance_start = r.next_u32();
      rw.instance_size = r.next_u32();
      rw.reserved = r.next_u32();
    } else {
      // Three longs: flags, instanceStart, instanceSize, reserved and ivarLayout as Java reads them.
      rw.flags = static_cast<std::uint64_t>(r.next_s64());
      rw.instance_start = static_cast<std::uint64_t>(r.next_s64());
      rw.instance_size = static_cast<std::uint64_t>(r.next_s64());
    }
    if (const std::uint64_t name = r.next_index(is32_); name != 0) rw.name = r.ascii(name);
    if (const std::uint64_t at = r.next_index(is32_); at != 0) rw.base_methods = nested(r, at, [&](Reader& n) { return method_list(n, MethodType::Instance); });
    if (const std::uint64_t at = r.next_index(is32_); at != 0) rw.base_protocols = nested(r, at, [&](Reader& n) { return protocol_list(n); });
    if (const std::uint64_t at = r.next_index(is32_); at != 0) rw.ivars = nested(r, at, [&](Reader& n) { return ivar_list(n); });
    rw.weak_ivar_layout = r.next_index(is32_);
    if (const std::uint64_t at = r.next_index(is32_); at != 0) rw.base_properties = nested(r, at, [&](Reader& n) { return property_list(n); });
    return rw;
  }

  /// A record read at `at`, the reader put back after (not where it throws).
  template <typename F>
  std::invoke_result_t<F&, Reader&> nested(Reader& r, std::uint64_t at, F&& read) {
    const std::uint64_t original = r.index();
    r.set_index(at);
    auto v = read(r);
    r.set_index(original);
    return v;
  }

  /// The same where the index has to be valid too, as the category's and protocol's readers have it.
  template <typename T, typename F>
  void nested_if_valid(Reader& r, T& into, F&& read) {
    const std::uint64_t at = r.next_index(is32_);
    if (at != 0 && r.valid(at)) into = nested(r, at, read);
  }

  MethodList method_list(Reader& r, MethodType type) {
    const Depth depth(*this);
    MethodList list;
    list.base = r.index();
    if (list.base == 0) return list;
    list.entsize_and_flags = r.next_s32();
    list.count = r.next_s32();
    const bool small = list.small();
    for (int i = 0; i < list.count; ++i) list.methods.push_back(method(r, type, small));
    return list;
  }

  Method method(Reader& r, MethodType type, bool small) {
    Method m;
    m.base = r.index();
    m.type = type;
    m.small = small;
    m.opt = out_.opt;
    if (small) {
      const std::int32_t name_offset = r.next_s32();
      const std::uint64_t name_at = m.base + static_cast<std::uint64_t>(static_cast<std::int64_t>(name_offset));
      std::uint64_t name_ptr = 0;
      if (is32_) {
        name_ptr = static_cast<std::uint64_t>(static_cast<std::int64_t>(r.s32(name_at)));
      } else if (out_.opt) {
        // In a dyld shared cache: relative to the selectors' base, or to the field.
        name_ptr = out_.opt->relative_selector_base > 0 ? out_.opt->address + static_cast<std::uint64_t>(out_.opt->relative_selector_base) + static_cast<std::uint64_t>(static_cast<std::int64_t>(name_offset))
                                                        : name_at;
      } else {
        name_ptr = static_cast<std::uint64_t>(r.s64(name_at));
      }
      m.name = r.ascii(name_ptr);
      const std::int32_t types_offset = r.next_s32();
      m.types = r.ascii(m.base + 4 + static_cast<std::uint64_t>(static_cast<std::int64_t>(types_offset)));
    } else {
      m.name = r.ascii(r.next_index(is32_));
      m.types = r.ascii(r.next_index(is32_));
    }
    m.imp = implementation(r, small);
    return m;
  }

  IvarList ivar_list(Reader& r) {
    IvarList list;
    list.base = r.index();
    list.entsize = r.next_s32();
    list.count = r.next_s32();
    for (int i = 0; i < list.count; ++i) {
      Ivar v;
      v.base = r.index();
      v.offset = r.next_index(is32_);
      // Java's signed `> 0`.
      if (const std::uint64_t name = r.next_index(is32_); static_cast<std::int64_t>(name) > 0 && r.valid(name)) v.name = r.ascii(name);
      if (const std::uint64_t type = r.next_index(is32_); static_cast<std::int64_t>(type) > 0 && r.valid(type)) v.type = r.ascii(type);
      v.alignment = r.next_s32();
      v.size = r.next_s32();
      list.ivars.push_back(std::move(v));
    }
    return list;
  }

  PropertyList property_list(Reader& r) {
    PropertyList list;
    list.base = r.index();
    list.entsize = r.next_s32();
    list.count = r.next_s32();
    for (int i = 0; i < list.count; ++i) {
      Property p;
      p.base = r.index();
      p.name = r.ascii(r.next_index(is32_));
      p.attributes = r.ascii(r.next_index(is32_));
      list.properties.push_back(std::move(p));
    }
    return list;
  }

  std::shared_ptr<ProtocolList> protocol_list(Reader& r) {
    const Depth depth(*this);
    auto list = std::make_shared<ProtocolList>();
    list->base = r.index();
    const std::int64_t count = is32_ ? static_cast<std::int64_t>(r.next_u32()) : r.next_s64();
    for (std::int64_t i = 0; i < count; ++i) {
      const std::uint64_t at = r.next_index(is32_);
      list->protocols.push_back(nested(r, at, [&](Reader& n) { return protocol(n); }));
    }
    return list;
  }

  Protocol protocol(Reader& r) {
    const Depth depth(*this);
    Protocol p;
    p.base = r.index();
    p.isa = r.next_index(is32_);
    if (const std::uint64_t name = r.next_index(is32_); name != 0 && r.valid(name)) p.name = r.ascii(name);
    nested_if_valid(r, p.protocols, [&](Reader& n) { return protocol_list(n); });
    nested_if_valid(r, p.instance_methods, [&](Reader& n) { return method_list(n, MethodType::Instance); });
    nested_if_valid(r, p.class_methods, [&](Reader& n) { return method_list(n, MethodType::Class); });
    nested_if_valid(r, p.optional_instance_methods, [&](Reader& n) { return method_list(n, MethodType::Instance); });
    nested_if_valid(r, p.optional_class_methods, [&](Reader& n) { return method_list(n, MethodType::Class); });
    nested_if_valid(r, p.instance_properties, [&](Reader& n) { return property_list(n); });
    if (is32_) {
      p.unknown0 = r.next_u32();
      p.unknown1 = r.next_u32();
    } else {
      p.unknown0 = static_cast<std::uint64_t>(r.next_s64());
      p.unknown1 = static_cast<std::uint64_t>(r.next_s64());
    }
    return p;
  }

  Category category(Reader& r) {
    Category c;
    c.base = r.index();
    if (const std::uint64_t name = r.next_index(is32_); name != 0 && r.valid(name)) c.name = r.ascii(name);
    // readClass: one already read, or a new one where the index is valid.
    const std::uint64_t index = r.next_index(is32_);
    if (const auto it = out_.class_index.find(index); it != out_.class_index.end()) {
      c.cls = it->second;
    } else if (index != 0 && r.valid(index)) {
      c.cls = nested(r, index, [&](Reader& n) { return read_class(n); });
    }
    if (c.cls != nullptr && c.cls->isa != nullptr) {
      nested_if_valid(r, c.instance_methods, [&](Reader& n) { return method_list(n, MethodType::Instance); });
      nested_if_valid(r, c.class_methods, [&](Reader& n) { return method_list(n, MethodType::Class); });
      nested_if_valid(r, c.protocols, [&](Reader& n) { return protocol_list(n); });
      nested_if_valid(r, c.instance_properties, [&](Reader& n) { return property_list(n); });
    }
    return c;
  }

  MessageReference message_ref(Reader& r) {
    MessageReference m;
    m.base = r.index();
    m.implementation = is32_ ? r.next_u32() : static_cast<std::uint64_t>(r.next_s64());
    if (const std::uint64_t sel = r.next_index(is32_); sel != 0) m.selector = r.ascii(sel);
    return m;
  }

 private:
  class Depth {
   public:
    explicit Depth(Objc2Reader& r) : r_(r) {
      if (++r_.depth_ > kMaxDepth) {
        --r_.depth_;
        throw StackOverflow();
      }
    }
    ~Depth() { --r_.depth_; }
    Depth(const Depth&) = delete;
    Depth& operator=(const Depth&) = delete;

   private:
    Objc2Reader& r_;
  };

  Objc2& out_;
  bool is32_;
  int depth_ = 0;
};

/// new LibObjcOptimization(program, sectionAddress): over a provider from the section's start.
LibObjcOptimization lib_objc_optimization(const Memory& memory, bool little, std::uint64_t at) {
  Reader r(memory, little, at);
  LibObjcOptimization o;
  o.version = r.next_s32();
  if (o.version <= 14) {
    o.selopt_offset = r.next_s32();
    o.headeropt_ro_offset = r.next_s32();
    o.clsopt_offset = r.next_s32();
    if (o.version >= 13) o.protocolopt1_offset = r.next_s32();
  } else {
    o.flags = r.next_s32();
    o.selopt_offset = r.next_s32();
    o.headeropt_ro_offset = r.next_s32();
    o.clsopt_offset = r.next_s32();
    o.protocolopt1_offset = r.next_s32();
    o.headeropt_rw_offset = r.next_s32();
    o.protocolopt2_offset = r.next_s32();
    if (o.version >= 16) {
      o.large_class_offset = r.next_s32();
      o.large_protocol_offset = r.next_s32();
      o.relative_selector_base = r.next_s64();
    }
  }
  o.address = at;
  return o;
}

/// Address.add past the space's end: Java's AddressOutOfBoundsException, which nothing catches.
std::uint64_t add(std::uint64_t at, std::uint64_t n) {
  if (at + n < at) throw std::out_of_range("Address Overflow in add: " + std::to_string(at) + " + " + std::to_string(n));
  return at + n;
}

}  // namespace

Objc2 parse_objc2(const Memory& memory, bool little_endian, int pointer_size, const std::vector<Block>& blocks) {
  Objc2 out;
  Reader r(memory, little_endian);
  Objc2Reader objc(out, pointer_size);
  const auto ptr = static_cast<std::uint64_t>(pointer_size);
  // The blocks of a name, in memory order (Collectors.groupingBy keeps it).
  const auto named = [&](std::string_view name) {
    std::vector<const Block*> found;
    for (const Block& b : blocks) {
      if (b.name == name) found.push_back(&b);
    }
    return found;
  };
  // log(message, e): the message and the IOException's.
  const auto log = [&](const std::string& message, const IoError& e) { out.log.push_back("Objc2TypeMetadata> " + message + ": " + e.what()); };

  for (const Block* b : named("__objc_opt_ro")) {
    try {
      out.opt = lib_objc_optimization(memory, little_endian, b->start);
    } catch (const IoError& e) {
      log("Failed to parse Objective-C libObjc optimizations from section '__objc_opt_ro'", e);
      break;
    }
  }
  for (const char* section : {"__objc_classrefs", "__objc_superrefs", "__objc_protorefs", "__objc_selrefs", "__objc_nlclslist"}) {
    for (const Block* b : named(section)) {
      std::uint64_t at = b->start;
      const std::uint64_t count = b->length / ptr;
      for (std::uint64_t i = 0; i < count; ++i) {
        out.refs.push_back(at);
        at = add(at, ptr);
      }
    }
  }
  // An image info that can't be read isn't caught.
  for (const Block* b : named("__objc_imageinfo")) {
    r.set_index(b->start);
    ImageInfo info;
    info.base = r.index();
    info.version = r.next_s32();
    info.flags = r.next_s32();
    out.image_infos.push_back(info);
  }
  // A list's IOException ends that list, the blocks after included.
  const auto list = [&](const char* section, const std::string& what, const auto& read) {
    try {
      for (const Block* b : named(section)) {
        std::uint64_t at = b->start;
        const std::uint64_t count = b->length / ptr;
        for (std::uint64_t i = 0; i < count; ++i) {
          const std::uint64_t entry = pointer_size == 4 ? r.u32(at) : static_cast<std::uint64_t>(r.s64(at));
          r.set_index(entry);
          read();
          out.refs.push_back(at);
          at = add(at, ptr);
        }
      }
    } catch (const IoError& e) {
      log("Failed to parse Objective-C " + what + " from section '" + section + "'", e);
    }
  };
  list("__objc_catlist", "categeory", [&] { out.categories.push_back(objc.category(r)); });
  list("__objc_classlist", "class", [&] { out.classes.push_back(objc.read_class(r)); });
  list("__objc_protolist", "protocol", [&] { out.protocols.push_back(objc.protocol(r)); });
  try {
    for (const Block* b : named("__objc_msgrefs")) {
      std::uint64_t at = b->start;
      const std::uint64_t count = b->length / (2 * ptr);
      for (std::uint64_t i = 0; i < count; ++i) {
        r.set_index(at);
        out.message_refs.push_back(objc.message_ref(r));
        at = add(at, 2 * ptr);
      }
    }
  } catch (const IoError& e) {
    log("Failed to parse Objective-C message reference from section '__objc_msgrefs'", e);
  }
  return out;
}

}  // namespace geryon::formats::objc
