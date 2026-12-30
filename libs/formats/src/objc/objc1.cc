// Objective-C 1's type metadata: Objc1TypeMetadata.parse and the Objc1* structures' constructors.
// Their pointers are read as ints (sign-extended into Java's long indexes) whatever the pointer
// size, and the strings through ObjcUtils.readNextIndex, as Java has them.

#include <type_traits>
#include <utility>

#include "geryon/formats/objc/objc.hh"

namespace geryon::formats::objc::v1 {

namespace {

constexpr int kMaxDepth = 512;

/// An int read as Java's long index.
std::uint64_t widen(std::int32_t v) { return static_cast<std::uint64_t>(static_cast<std::int64_t>(v)); }

class Objc1Reader {
 public:
  Objc1Reader(int pointer_size, bool is_arm) : is32_(pointer_size == 4), is_arm_(is_arm) {}

  Module module(Reader& r) {
    Module m;
    m.base = r.index();
    m.version = r.next_s32();
    m.size = r.next_s32();
    m.name = r.next_string(is32_);
    if (const std::int32_t symtab = r.next_s32(); symtab != 0) {
      Reader at = r.clone(widen(symtab));
      m.symbol_table = symbol_table(at);
    }
    return m;
  }

  Protocol protocol(Reader& r) {
    const Depth depth(*this);
    Protocol p;
    p.base = r.index();
    p.isa = r.next_s32();
    p.name = r.next_string(is32_);
    p.protocol_list = clone_of(r, [&](Reader& n) { return std::make_shared<ProtocolList>(protocol_list(n)); });
    p.instance_methods = clone_of(r, [&](Reader& n) { return protocol_method_list(n, MethodType::Instance); });
    p.class_methods = clone_of(r, [&](Reader& n) { return protocol_method_list(n, MethodType::Class); });
    return p;
  }

 private:
  /// A record read from a clone at the next int: reader.clone(reader.readNextInt()).
  template <typename F>
  std::invoke_result_t<F&, Reader&> clone_of(Reader& r, F&& read) {
    Reader at = r.clone(widen(r.next_s32()));
    return read(at);
  }

  SymbolTable symbol_table(Reader& r) {
    SymbolTable t;
    t.base = r.index();
    t.sel_ref_cnt = r.next_s32();
    t.refs = r.next_s32();
    t.cls_def_cnt = r.next_s16();
    t.cat_def_cnt = r.next_s16();
    for (int i = 0; i < t.cls_def_cnt; ++i) {
      const std::uint64_t at = widen(r.next_s32());
      const std::uint64_t old = r.index();
      r.set_index(at);
      t.classes.push_back(objc_class(r));
      r.set_index(old);
    }
    for (int i = 0; i < t.cat_def_cnt; ++i) {
      const std::uint64_t at = widen(r.next_s32());
      const std::uint64_t old = r.index();
      r.set_index(at);
      t.categories.push_back(category(r));
      r.set_index(old);
    }
    return t;
  }

  Class objc_class(Reader& r) {
    Class c;
    c.base = r.index();
    c.isa = clone_of(r, [&](Reader& n) { return meta_class(n); });
    c.super_class = r.next_string(is32_);
    c.name = r.ascii(widen(r.next_s32()));
    c.version = r.next_s32();
    c.info = r.next_s32();
    c.instance_size = r.next_s32();
    c.variable_list = clone_of(r, [&](Reader& n) { return ivar_list(n); });
    c.method_list = clone_of(r, [&](Reader& n) { return method_list(n, MethodType::Instance); });
    c.cache = r.next_s32();
    c.protocols = clone_of(r, [&](Reader& n) { return protocol_list(n); });
    c.unknown0 = r.next_s32();
    c.unknown1 = r.next_s32();
    return c;
  }

  /// Its method list is read as instance methods, as Java reads it.
  MetaClass meta_class(Reader& r) {
    MetaClass m;
    m.base = r.index();
    m.isa = r.next_string(is32_);
    m.super_class = r.next_string(is32_);
    m.name = r.next_string(is32_);
    m.version = r.next_s32();
    m.info = r.next_s32();
    m.instance_size = r.next_s32();
    m.variable_list = clone_of(r, [&](Reader& n) { return ivar_list(n); });
    m.method_list = clone_of(r, [&](Reader& n) { return method_list(n, MethodType::Instance); });
    m.cache = r.next_s32();
    m.protocols = clone_of(r, [&](Reader& n) { return protocol_list(n); });
    m.unknown0 = r.next_s32();
    m.unknown1 = r.next_s32();
    return m;
  }

  Category category(Reader& r) {
    Category c;
    c.base = r.index();
    c.category_name = r.ascii(widen(r.next_s32()));
    c.class_name = r.ascii(widen(r.next_s32()));
    c.instance_methods = clone_of(r, [&](Reader& n) { return method_list(n, MethodType::Instance); });
    c.class_methods = clone_of(r, [&](Reader& n) { return method_list(n, MethodType::Class); });
    c.protocols = clone_of(r, [&](Reader& n) { return protocol_list(n); });
    if (is_arm_) {
      c.unknown0 = r.next_s32();
      c.unknown1 = r.next_s32();
    }
    return c;
  }

  IvarList ivar_list(Reader& r) {
    IvarList l;
    l.base = r.index();
    if (l.base == 0) return l;
    l.ivar_count = r.next_s32();
    for (int i = 0; i < l.ivar_count; ++i) {
      Ivar v;
      v.base = r.index();
      v.name = r.next_string(is32_);
      v.type = r.next_string(is32_);
      v.offset = r.next_s32();
      l.ivars.push_back(std::move(v));
    }
    return l;
  }

  /// Its obsolete list is read as one too, and that one's, until one at 0.
  MethodList method_list(Reader& r, MethodType type) {
    const Depth depth(*this);
    MethodList l;
    l.base = r.index();
    if (l.base == 0) return l;
    l.obsolete = clone_of(r, [&](Reader& n) { return std::make_shared<MethodList>(method_list(n, type)); });
    l.method_count = r.next_s32();
    for (int i = 0; i < l.method_count; ++i) {
      Method m;
      m.base = r.index();
      m.type = type;
      m.name = r.next_string(is32_);
      m.signature = r.next_string(is32_);
      m.address = r.next_s32();
      l.methods.push_back(std::move(m));
    }
    return l;
  }

  /// Its next list is read as one too, and that one's, until one at 0.
  ProtocolList protocol_list(Reader& r) {
    const Depth depth(*this);
    ProtocolList l;
    l.base = r.index();
    if (l.base == 0) return l;
    l.next = clone_of(r, [&](Reader& n) { return std::make_shared<ProtocolList>(protocol_list(n)); });
    l.count = r.next_s32();
    for (int i = 0; i < l.count; ++i) {
      const std::uint64_t at = widen(r.next_s32());
      const std::uint64_t old = r.index();
      r.set_index(at);
      l.protocols.push_back(protocol(r));
      r.set_index(old);
    }
    return l;
  }

  ProtocolMethodList protocol_method_list(Reader& r, MethodType type) {
    ProtocolMethodList l;
    l.base = r.index();
    if (l.base == 0) return l;
    l.method_count = r.next_s32();
    for (int i = 0; i < l.method_count; ++i) {
      ProtocolMethod m;
      m.base = r.index();
      m.type = type;
      m.name = r.next_string(is32_);
      m.types = r.next_string(is32_);
      l.methods.push_back(std::move(m));
    }
    return l;
  }

  class Depth {
   public:
    explicit Depth(Objc1Reader& r) : r_(r) {
      if (++r_.depth_ > kMaxDepth) {
        --r_.depth_;
        throw StackOverflow();
      }
    }
    ~Depth() { --r_.depth_; }
    Depth(const Depth&) = delete;
    Depth& operator=(const Depth&) = delete;

   private:
    Objc1Reader& r_;
  };

  bool is32_, is_arm_;
  int depth_ = 0;
};

}  // namespace

Objc1 parse_objc1(const Memory& memory, bool little_endian, int pointer_size, bool is_arm, const std::vector<Block>& blocks) {
  Objc1 out;
  Reader r(memory, little_endian);
  Objc1Reader objc(pointer_size, is_arm);
  const auto log = [&](const std::string& message, const IoError& e) { out.log.push_back("Objc1TypeMetadata> " + message + ": " + e.what()); };
  // Each block of the name from its start while the reader's before its last byte (Java's signed
  // compare); an IOException ends the section.
  const auto each = [&](const char* section, const std::string& what, const auto& read) {
    try {
      for (const Block& b : blocks) {
        if (b.name != section || b.length == 0) continue;
        const auto end = static_cast<std::int64_t>(b.start + b.length - 1);
        r.set_index(b.start);
        while (static_cast<std::int64_t>(r.index()) < end) read();
      }
    } catch (const IoError& e) {
      log("Failed to parse " + what + " from section '" + section + "'", e);
    }
  };
  each("__module_info", "modules", [&] { out.modules.push_back(objc.module(r)); });
  each("__protocol", "protocols", [&] { out.protocols.push_back(objc.protocol(r)); });
  return out;
}

}  // namespace geryon::formats::objc::v1
