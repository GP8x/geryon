// MemoryMapXmlMgr: MEMORY_MAP's sections, each made a block as MemoryBlockUtils makes it.
// MemoryMapDB's checks run here first, in its order, so that what they throw is logged (or
// thrown) as Java's managers do; an item is applied only once it would succeed.

#include <algorithm>
#include <filesystem>
#include <map>
#include <memory>

#include "../items.hh"
#include "geryon/program/symbols.hh"
#include "sections.hh"
#include "xml_values.hh"

namespace geryon::loaders::xml {

namespace {

using changeset::Value;

constexpr std::string_view kIllegalArgument = "java.lang.IllegalArgumentException";
constexpr std::string_view kIllegalState = "java.lang.IllegalStateException";
constexpr std::string_view kNullPointer = "java.lang.NullPointerException";
constexpr std::string_view kConflict = "ghidra.program.model.mem.MemoryConflictException";
constexpr std::string_view kOverflow = "ghidra.program.model.address.AddressOverflowException";
constexpr std::string_view kFileNotFound = "java.io.FileNotFoundException";

// Memory.MAX_BLOCK_SIZE and MAX_BINARY_SIZE: 16 GiB.
constexpr std::int64_t kMaxBytes = std::int64_t{16} << 30;
// setData's reads, 512 KiB at a time.
constexpr std::int32_t kChunk = 512 * 1024;

JavaError error(std::string_view type, std::string message) { return JavaError(std::string(type), std::move(message)); }

const std::string& name_of(const Event* e) {
  if (e == nullptr) throw error(kNullPointer, "Cannot invoke \"ghidra.xml.XmlElement.getName()\" because \"element\" is null");
  return e->name;
}

/// The byte[] a section's MEMORY_CONTENTS fill: 0xFF, with each read from a file over it.
struct Contents {
  std::int32_t length = 0;
  Value::List runs;
};

/// MemoryMapDB.checkBlockName.
void check_name(const std::string* name) {
  const bool valid = name != nullptr && !name->empty() && std::ranges::none_of(*name, [](char c) { return static_cast<unsigned char>(c) < 0x20; });
  if (!valid) throw error(kIllegalArgument, "Invalid block name: " + (name != nullptr ? *name : std::string("null")));
}

/// MemoryMapDB.checkBlockSize.
void check_size(const Context& ctx, std::int64_t length) {
  if (length > kMaxBytes) throw error(kIllegalState, "New memory block NOT added: exceeds the maximum memory block byte size of 16 GByte(s)");
  std::int64_t total = length;
  for (const BlockInfo& b : ctx.sink.blocks()) total += static_cast<std::int64_t>(b.length);
  if (total < 0 || total > kMaxBytes) {
    throw error(kIllegalState, "New memory block NOT added: would cause total number of initialized program bytes to exceed the maximum program size of 16 GBytes");
  }
}

/// What createOverlaySpace checks of a block bound for a new overlay, else checkRange: where the
/// block may not go.
void check_place(const Context& ctx, const std::optional<XmlAddress>& start, std::int64_t length, bool overlay) {
  if (!start) throw error(kNullPointer, "Cannot invoke \"ghidra.program.model.address.Address.getAddressSpace()\" because \"start\" is null");
  const program::AddressSpace& space = *start->space;
  if (overlay && !space.is_overlay()) {
    if (auto end = add_no_wrap(*start, length - 1); !end) throw error(kOverflow, end.error());
    return;
  }
  if (!space.is_memory()) {
    throw error(kIllegalArgument, "Invalid memory address for block: " + space.name + ":" + program::ghidra_address_string(start->address(), start->segment, false));
  }
  if (length == 0) throw error(kIllegalArgument, "Block must have a non-zero length");
  const auto end = add_no_wrap(*start, length - 1);
  if (!end) throw error(kOverflow, end.error());
  if (end->offset < start->offset) throw error(kIllegalArgument, "Start address must be less than or equal to end address");
  if (&space == &ctx.addresses.default_space() && start->offset < ctx.image_base && end->offset >= ctx.image_base) {
    throw error(kConflict, "Block may not span image base address (" + XmlAddress{&space, ctx.image_base, std::nullopt}.str() + ")");
  }
  for (const BlockInfo& b : ctx.sink.blocks()) {
    if (b.start.space == space.name && b.start.offset <= end->offset && start->offset - b.start.offset < b.length) {
      throw error(kConflict, "Part of range (" + start->str() + ", " + end->str() + ") already exists in memory.");
    }
  }
}

/// The block an item made, by the start it gives back: an overlay space it made is the factory's
/// from now on.
XmlAddress made_at(Context& ctx, const Value& result, const XmlAddress& asked) {
  const std::string* text = result.as_text();
  if (text == nullptr) return asked;
  const std::size_t colon = text->rfind(':');
  const std::string space = text->substr(0, colon);
  const program::AddressSpace* s = ctx.addresses.find(space);
  if (s == nullptr) s = &ctx.addresses.add_overlay(space, *asked.space);
  return XmlAddress{s, asked.offset, asked.segment};
}

/// An item that ought to succeed, its error what Java would have had no reason to throw.
Value must_apply(Context& ctx, std::string op, Value::Object fields) {
  auto r = ctx.try_apply(std::move(op), std::move(fields));
  if (!r) throw error(kIllegalArgument, r.error().message);
  return std::move(*r);
}

int permissions(const std::string* text) {
  const std::string p = text != nullptr ? *text : "r";
  return (p.find('r') != std::string::npos ? detail::kRead : 0) | (p.find('w') != std::string::npos ? detail::kWrite : 0) |
         (p.find('x') != std::string::npos ? detail::kExecute : 0);
}

/// new File(new File(dir), name).getPath(): the child's slashes doubled or trailing dropped, then
/// joined; FileUtilities.getSecureFile's lexical check that it stays in `dir`.
std::string secure_file(const std::string& dir, const std::string& name) {
  const auto normal = [](std::string_view p) {
    std::string out;
    for (const char c : p) {
      if (c == '/' && !out.empty() && out.back() == '/') continue;
      out += c;
    }
    if (out.size() > 1 && out.back() == '/') out.pop_back();
    return out;
  };
  const std::string parent = normal(dir), child = normal(name);
  std::string path = child.empty() ? parent : parent == "/" ? (child.front() == '/' ? child : "/" + child) : parent + (child.front() == '/' ? "" : "/") + child;
  const std::filesystem::path a = std::filesystem::path(path).lexically_normal(), b = std::filesystem::path(parent).lexically_normal();
  const bool inside = name.find('\0') == std::string::npos && std::mismatch(b.begin(), b.end(), a.begin(), a.end()).first == b.end();
  if (!inside) throw error("java.io.IOException", "Path traversal detected! '" + name + "' escapes '" + parent + "'");
  return path;
}

/// setData: `length` bytes of a file from `file_offset` read into `bytes` at `offset`, 512 KiB at
/// a time; a read past the array ends it with a message, the file's end quietly.
void set_data(Context& ctx, Contents& bytes, std::int32_t offset, const std::string* file_name, std::int32_t file_offset, std::int32_t length) {
  if (file_name == nullptr) throw error(kNullPointer, "");
  const std::string path = secure_file(ctx.directory, *file_name);
  // new RandomAccessFile(f, "r"); a file read before is the same bytes.
  const std::string attachment = "xml:" + path;
  auto known = ctx.attachments.find(attachment);
  if (known == ctx.attachments.end()) {
    if (!ctx.request.open_related) throw error(kFileNotFound, path + " (No such file or directory)");
    auto opened = ctx.request.open_related(path);
    if (!opened) throw error(kFileNotFound, opened.error().message);
    auto provider = std::make_shared<ByteProvider>(std::move(*opened));
    ctx.sink.attach(attachment, Attachment{provider, provider->bytes()});
    known = ctx.attachments.emplace(attachment, provider->length()).first;
  }
  const std::uint64_t size = known->second;
  for (std::int32_t pos = 0; pos < length;) {
    std::int32_t n = kChunk;
    if (static_cast<std::int32_t>(static_cast<std::uint32_t>(n) + static_cast<std::uint32_t>(pos)) > length) n = length - pos;
    const auto at = static_cast<std::int32_t>(static_cast<std::uint32_t>(file_offset) + static_cast<std::uint32_t>(pos));
    if (at < 0) throw error("java.io.IOException", "Negative seek offset");
    const auto into = static_cast<std::int32_t>(static_cast<std::uint32_t>(offset) + static_cast<std::uint32_t>(pos));
    if (into < 0 || n < 0 || n > bytes.length - into) {
      // RandomAccessFile.read's IndexOutOfBoundsException, before it reads.
      ctx.log.append("Invalid bin file offset " + std::to_string(offset) + " with length " + std::to_string(length));
      return;
    }
    if (static_cast<std::uint64_t>(at) >= size) return;
    const auto got = static_cast<std::int32_t>(std::min<std::uint64_t>(static_cast<std::uint64_t>(n), size - static_cast<std::uint64_t>(at)));
    if (got <= 0) return;
    bytes.runs.push_back(Value::object({{"offset", Value::integer(into)}, {"attachment", Value::text(attachment)}, {"from", Value::integer(at)},
                                        {"length", Value::integer(got)}}));
    pos += got;
  }
}

/// MemoryBlockUtils.createInitializedBlock from a stream: a conflict makes it an overlay instead.
XmlAddress create_initialized(Context& ctx, bool overlay, const std::string* name, const std::optional<XmlAddress>& start, const Contents& bytes,
                              const std::string* comment, int flags) {
  check_name(name);
  check_size(ctx, bytes.length);
  bool conflict = false;
  try {
    check_place(ctx, start, bytes.length, overlay);
  } catch (const JavaError& e) {
    if (e.type != kConflict) throw;
    check_place(ctx, start, bytes.length, true);
    overlay = conflict = true;
  }
  Value::Object fields{{"name", Value::text(*name)},        {"address", Value::text(start->item())}, {"length", Value::integer(bytes.length)},
                       {"fill", Value::integer(0xff)},      {"runs", Value::list(bytes.runs)},      {"overlay", Value::boolean(overlay)},
                       {"flags", Value::integer(flags)}};
  if (comment != nullptr) fields.emplace_back("comment", Value::text(*comment));
  const Value made = must_apply(ctx, "block_from_runs", std::move(fields));
  if (conflict) {
    ctx.log.append("Conflict attempting to create memory block: " + *name + " at address " + start->str() + " Created block in new overlay instead");
  }
  return made_at(ctx, made, *start);
}

void read_initialized(Context& ctx, const std::string* name, const std::optional<XmlAddress>& addr, const std::optional<std::string>& overlay_name,
                      std::int32_t length, const std::string* comment, int flags, bool artificial) {
  PullParser& parser = *ctx.parser;
  if (length < 0) throw error("java.lang.NegativeArraySizeException", std::to_string(length));
  Contents bytes{length, {}};
  while (name_of(parser.peek()) == "MEMORY_CONTENTS") {
    const Event& c = *parser.next();
    std::optional<XmlAddress> start = addr;
    if (c.has("START_ADDR")) {
      std::string s = *c.attribute("START_ADDR");
      if (const std::size_t i = s.find("::"); i != std::string::npos && i > 0) s = s.substr(i + 2);
      start = ctx.addresses.parse(&s);
    }
    const std::string* file_name = c.attribute("FILE_NAME");
    const std::int32_t file_offset = parse_int(c.attribute("FILE_OFFSET"));
    const std::int32_t content_length = c.has("LENGTH") ? parse_int(c.attribute("LENGTH")) : length;
    // (int) startAddr.subtract(addr).
    if (!start) throw error(kNullPointer, "Cannot invoke \"ghidra.program.model.address.Address.subtract(ghidra.program.model.address.Address)\" because \"startAddr\" is null");
    if (!addr) throw error(kNullPointer, "Cannot invoke \"ghidra.program.model.address.Address.getAddressSpace()\" because \"addr2\" is null");
    const auto base = [](const program::AddressSpace* s) { return s->is_overlay() ? s->overlay_base : s; };
    if (base(start->space) != base(addr->space)) {
      throw error(kIllegalArgument, "Address are in different spaces " + start->space->name + " != " + addr->space->name);
    }
    const auto offset = static_cast<std::int32_t>(static_cast<std::uint32_t>(start->offset - addr->offset));
    set_data(ctx, bytes, offset, file_name, file_offset, content_length);
    (void)parser.next();
  }
  if (overlay_name) {
    const XmlAddress at = create_initialized(ctx, true, &*overlay_name, addr, bytes, comment, flags | (artificial ? detail::kArtificial : 0));
    // Then setName(NAME): the overlay's space keeps the name it was made with.
    if (name == nullptr) throw error(kNullPointer, "Cannot invoke \"String.equals(Object)\" because \"name\" is null");
    if (*name != *overlay_name) {
      check_name(name);
      must_apply(ctx, "block_set_at", {{"address", Value::text(at.item())}, {"name", Value::text(*name)}});
    }
  } else {
    (void)create_initialized(ctx, false, name, addr, bytes, comment, flags);
  }
}

/// MemoryBlockUtils.createBitMappedBlock / createByteMappedBlock, as MEMORY_MAP calls them: named
/// for the overlay, comment and source both the section's comment, never an overlay.
void read_mapped(Context& ctx, const Event& mapped, const std::optional<std::string>& overlay_name, const std::optional<XmlAddress>& addr, std::int32_t length,
                 const std::string* comment, int flags) {
  const bool bits = mapped.name == "BIT_MAPPED";
  const std::string* source_text = mapped.attribute("SOURCE_ADDRESS");
  if (source_text == nullptr) throw error(kNullPointer, "Cannot invoke \"String.startsWith(String)\" because \"addrString\" is null");
  const std::optional<XmlAddress> source = ctx.addresses.get(*source_text);
  const std::string* name = overlay_name ? &*overlay_name : nullptr;
  try {
    check_name(name);
    check_size(ctx, length);
    // The source must hold what's mapped.
    if (!source) {
      throw error(kNullPointer, bits ? "Cannot invoke \"ghidra.program.model.address.Address.addNoWrap(long)\" because \"mappedAddress\" is null"
                                     : "Cannot invoke \"ghidra.program.model.address.Address.addNoWrap(long)\" because \"mappedSourceBaseAddress\" is null");
    }
    if (!bits && length - 1 < 0) throw error(kIllegalArgument, "negative offset");
    if (auto end = add_no_wrap(*source, bits ? (static_cast<std::int64_t>(length) - 1) / 8 : static_cast<std::int64_t>(length) - 1); !end) {
      throw error(kOverflow, end.error());
    }
    check_place(ctx, addr, length, false);
    must_apply(ctx, "block_create_mapped", {{"name", Value::text(*name)},
                                            {"address", Value::text(addr->item())},
                                            {"length", Value::integer(length)},
                                            {"mapped", Value::text(source->item())},
                                            {"bits", Value::boolean(bits)}});
    Value::Object set{{"address", Value::text(addr->item())}, {"flags", Value::integer(flags)}};
    if (comment != nullptr) {
      set.emplace_back("comment", Value::text(*comment));
      set.emplace_back("source", Value::text(*comment));
    }
    must_apply(ctx, "block_set_at", std::move(set));
  } catch (const JavaError& e) {
    ctx.log.append("Failed to create '" + (name != nullptr ? *name : std::string("null")) + "' mapped memory block: " + e.what());
  }
  (void)ctx.parser->next();
}

/// MemoryBlockUtils.createUninitializedBlock: named NAME, its overlay too.
void read_uninitialized(Context& ctx, const std::string* name, const std::optional<XmlAddress>& addr, bool overlay, std::int32_t length,
                        const std::string* comment, int flags) {
  try {
    check_name(name);
    check_size(ctx, length);
    check_place(ctx, addr, length, overlay);
    Value::Object fields{{"name", Value::text(*name)}, {"address", Value::text(addr->item())}, {"length", Value::integer(length)},
                         {"overlay", Value::boolean(overlay)}, {"flags", Value::integer(flags)}};
    if (comment != nullptr) fields.emplace_back("comment", Value::text(*comment));
    const Value made = must_apply(ctx, "block_uninitialized", std::move(fields));
    if (made.as_text() == nullptr) throw error(kIllegalArgument, "the block wasn't made");
    (void)made_at(ctx, made, *addr);
  } catch (const JavaError& e) {
    ctx.log.append("Failed to create '" + (name != nullptr ? *name : std::string("null")) + "' memory block: " + e.what());
  }
}

/// processMemoryBlock: the section's attributes (what they throw ends the import), then its
/// block, what goes wrong there logged; the rest of the section skipped either way.
void read_section(Context& ctx, const Event& section) {
  PullParser& parser = *ctx.parser;
  const std::string* name = section.attribute("NAME");
  const std::string* addr_text = section.attribute("START_ADDR");
  const std::optional<XmlAddress> addr = ctx.addresses.parse(addr_text);
  if (addr_text == nullptr) throw error(kNullPointer, "Cannot invoke \"String.indexOf(String)\" because \"addrStr\" is null");
  const std::optional<std::string> overlay_name = parse_overlay_name(*addr_text);
  const std::int32_t length = parse_int(section.attribute("LENGTH"));
  int flags = permissions(section.attribute("PERMISSIONS"));
  const std::string* volatility = section.attribute("VOLATILE");
  if (volatility != nullptr && *volatility == "y") flags |= detail::kVolatile;
  const std::string* artificial = section.attribute("ARTIFICIAL");
  const bool is_artificial = artificial != nullptr && *artificial == "y";
  const std::string* comment = section.attribute("COMMENT");
  try {
    const std::string& first = name_of(parser.peek());
    if (first == "MEMORY_CONTENTS") {
      read_initialized(ctx, name, addr, overlay_name, length, comment, flags, is_artificial);
    } else if (first == "BIT_MAPPED" || first == "BYTE_MAPPED") {
      read_mapped(ctx, *parser.peek(), overlay_name, addr, length, comment, flags);
    } else {
      read_uninitialized(ctx, name, addr, overlay_name.has_value(), length, comment, flags);
    }
  } catch (const JavaError& e) {
    if (e.type == kFileNotFound) {
      (void)parser.discard_subtree(section);
      throw;
    }
    ctx.log.append_exception(e);
  }
  (void)parser.discard_subtree(section);
}

}  // namespace

void read_memory_map(Context& ctx) {
  PullParser& parser = *ctx.parser;
  (void)parser.next();
  const Event* e = parser.next();
  while (name_of(e) == "MEMORY_SECTION") {
    read_section(ctx, *e);
    e = parser.next();
  }
  if (e->start || e->name != "MEMORY_MAP") throw error("org.xml.sax.SAXParseException", "Expected MEMORY_MAP end tag, got " + e->name);
}

}  // namespace geryon::loaders::xml
