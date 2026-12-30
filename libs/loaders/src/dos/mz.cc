// MzLoader: a DOS MZ executable that's neither PE nor NE. Its image loads at segment 0x1000,
// a block per segment its relocations and entry point name, each segment's far-return prologue
// moved into the segment before it; the header goes into an overlay.

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>

#include "geryon/formats/ne/ne.hh"
#include "geryon/formats/pe/pe_header.hh"
#include "geryon/loaders/loader.hh"
#include "geryon/program/symbols.hh"
#include "items.hh"
#include "registry.hh"
#include "types.hh"

namespace geryon::loaders {

namespace {

using changeset::Value;
namespace ne = formats::ne;
namespace pe = formats::pe;

constexpr std::string_view kName = "Old-style DOS Executable (MZ)";
constexpr int kInitialSegment = 0x1000;
constexpr std::uint8_t kFarReturn = 0xcb, kMovDx = 0xba;

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// MzExecutable: OldDOSHeader's fields, as Java's shorts, and the relocation table.
struct MzExecutable {
  struct Relocation {
    int offset = 0, segment = 0;
  };
  std::int16_t e_magic = 0, e_cblp = 0, e_cp = 0, e_crlc = 0, e_cparhdr = 0, e_minalloc = 0, e_maxalloc = 0, e_ss = 0, e_sp = 0, e_csum = 0,
               e_ip = 0, e_cs = 0, e_lfarlc = 0, e_ovno = 0;
  std::vector<Relocation> relocations;

  [[nodiscard]] bool dos_signature() const { return e_magic == 0x5a4d; }

  explicit MzExecutable(const ByteProvider& provider) {
    BinaryReader r(provider, true);
    e_magic = r.next_s16();
    if (dos_signature()) {
      for (std::int16_t* f : {&e_cblp, &e_cp, &e_crlc, &e_cparhdr, &e_minalloc, &e_maxalloc, &e_ss, &e_sp, &e_csum, &e_ip, &e_cs, &e_lfarlc, &e_ovno}) {
        *f = r.next_s16();
      }
    }
    // setPointerIndex(e_lfarlc): a negative short is a negative index.
    r.set_index(static_cast<std::uint64_t>(static_cast<std::int64_t>(e_lfarlc)));
    for (std::int16_t i = 0; i < e_crlc; ++i) {
      Relocation rel;
      rel.offset = r.next_u16();
      rel.segment = r.next_u16();
      relocations.push_back(rel);
    }
  }
};

bool is_pe(const ByteProvider& provider) {
  try {
    const pe::PortableExecutable p(provider);
    return p.nt().has_value();
  } catch (const IoError&) {
    return false;
  }
}

bool is_ne(const ByteProvider& provider) {
  try {
    const ne::NewExecutable n(provider, std::nullopt);
    return n.windows().has_value();
  } catch (const IoError&) {
    return false;
  }
}

/// A block as the load leaves it, for what later steps read of memory.
struct Block {
  std::string name;
  std::uint64_t start = 0, length = 0;
  std::uint32_t segment = 0;
  bool initialized = false;
  std::int64_t file_offset = 0;  ///< of its first byte, initialized blocks only
  [[nodiscard]] std::uint64_t end() const { return start + length - 1; }
  [[nodiscard]] bool contains(std::uint64_t a) const { return start <= a && a <= end(); }
};

class Builder {
 public:
  Builder(const MzExecutable& mz, const ByteProvider& provider, ProgramSink& sink, const Language& language, MessageLog& log)
      : mz_(mz), provider_(provider), sink_(sink), space_(language.default_space()), log_(log) {}

  Result<void> load() {
    relocation_fixups();
    if (auto r = memory_blocks(); !r) return r;
    if (auto r = adjust_segment_starts(); !r) return r;
    relocations();
    entry_point();
    registers();
    markup_headers();
    return {};
  }

 private:
  /// RelocationFixup: where a relocation is, and the segment it puts there.
  struct Fixup {
    MzExecutable::Relocation relocation;
    std::uint64_t address = 0;
    std::uint32_t address_segment = 0;
    int segment = 0;
    bool valid = false;
  };

  [[nodiscard]] std::string at(std::uint64_t flat) const { return space_.name + ":" + hex(flat); }
  /// SegmentedAddress.toString.
  [[nodiscard]] std::string shown(std::uint64_t flat, std::uint32_t segment) const {
    return program::ghidra_address_string(program::Address{&space_, flat}, segment);
  }
  [[nodiscard]] int header_bytes() const { return static_cast<std::uint16_t>(mz_.e_cparhdr) << 4; }
  /// addressToFileOffset.
  [[nodiscard]] int file_offset(int segment, int offset) const { return (segment << 4) + offset + header_bytes(); }
  static std::uint64_t flat(int segment, int offset) { return (static_cast<std::uint64_t>(segment) << 4) + static_cast<std::uint64_t>(offset); }

  Result<Value> try_apply(std::string op, Value::Object fields) { return sink_.apply(detail::item(std::move(op), std::move(fields))); }
  void apply(std::string op, Value::Object fields) { (void)sink_.apply(detail::item(std::move(op), std::move(fields))); }

  void relocation_fixups() {
    for (const MzExecutable::Relocation& rel : mz_.relocations) {
      Fixup f;
      f.relocation = rel;
      f.address_segment = static_cast<std::uint32_t>((kInitialSegment + rel.segment) & 0xffff);
      f.address = flat(static_cast<int>(f.address_segment), rel.offset);
      const int offset = file_offset(rel.segment, rel.offset);
      try {
        const int value = BinaryReader(provider_, true).u16(static_cast<std::uint64_t>(offset));
        f.segment = (kInitialSegment + value) & 0xffff;
        f.valid = true;
      } catch (const IoError& e) {
        log_.append("Failed to process relocation: " + shown(f.address, f.address_segment) + " (" + e.what() + ")");
      }
      fixups_.push_back(f);
    }
  }

  Result<void> memory_blocks() {
    // The segments the relocations name, and the load module's and the entry's: a TreeSet of
    // their addresses, so in flat order.
    std::set<int> known;
    for (const Fixup& f : fixups_) {
      if (f.valid) known.insert(f.segment);
    }
    known.insert(kInitialSegment);
    if (mz_.e_cs > 0) known.insert((kInitialSegment + mz_.e_cs) & 0xffff);
    const auto file_length = static_cast<std::int64_t>(provider_.length());
    int end_offset = ((static_cast<std::uint16_t>(mz_.e_cp) - 1) << 9) + static_cast<std::uint16_t>(mz_.e_cblp);
    // An e_cblp of 0 is a last page that's full: Java's sum loses it.
    if (mz_.e_cblp == 0 && mz_.e_cp != 0) end_offset = static_cast<std::uint16_t>(mz_.e_cp) << 9;
    if (end_offset > file_length) {
      char buf[96];
      std::snprintf(buf, sizeof buf, "File is 0x%llx bytes but header reports 0x%x", static_cast<unsigned long long>(file_length), static_cast<unsigned>(end_offset));
      log_.append(buf);
      end_offset = static_cast<int>(file_length);
    }
    const std::vector<int> ordered(known.begin(), known.end());
    std::optional<Block> last;
    for (std::size_t i = 0; i < ordered.size(); ++i) {
      const int segment = ordered[i];
      const int segment_offset = file_offset((segment - kInitialSegment) & 0xffff, 0);
      int bytes = 0;
      if (i + 1 < ordered.size()) {
        bytes = file_offset((ordered[i + 1] - kInitialSegment) & 0xffff, 0) - segment_offset;
      } else {
        bytes = end_offset - segment_offset;
      }
      if (bytes <= 0) {
        log_.append("No file data available for defined segment at: " + shown(flat(segment, 0), static_cast<std::uint32_t>(segment)));
        continue;
      }
      int uninitialized = 0;
      if (segment_offset + bytes > end_offset) {
        const int all = bytes;
        if (segment_offset > end_offset) {
          bytes = 0;
          uninitialized = all;
        } else {
          bytes = end_offset - segment_offset;
          uninitialized = all - bytes;
        }
      }
      const std::string name = "CODE_" + std::to_string(i);
      const std::uint64_t start = flat(segment, 0);
      if (bytes > 0) {
        // MemoryBlockUtils.createInitializedBlock(FileBytes): what goes wrong fails the load.
        auto made = try_apply("block_from_file", {{"name", Value::text(name)},
                                                  {"address", Value::text(at(start))},
                                                  {"file_bytes", Value::integer(0)},
                                                  {"offset", Value::integer(segment_offset)},
                                                  {"length", Value::integer(bytes)},
                                                  {"flags", Value::integer(detail::kRead | detail::kWrite | detail::kExecute)},
                                                  {"comment", Value::text("")},
                                                  {"source", Value::text("mz")},
                                                  {"segment", Value::integer(segment)}});
        if (!made) return std::unexpected(made.error());
        Block b{name, start, static_cast<std::uint64_t>(bytes), static_cast<std::uint32_t>(segment), true, segment_offset};
        blocks_.push_back(b);
        last = b;
      }
      if (uninitialized > 0) {
        // segmentAddr.add(numBytes): the segment's, while the offset stays 16-bit.
        const std::uint64_t tail = start + static_cast<std::uint64_t>(bytes);
        const std::uint32_t tail_segment = program::segment_within(space_, tail, static_cast<std::uint32_t>(segment));
        if (auto b = uninitialized_block(name + "u", tail, static_cast<std::uint64_t>(uninitialized), tail_segment)) last = *b;
      }
    }
    if (end_offset < file_length) {
      char buf[128];
      std::snprintf(buf, sizeof buf, "File contains 0x%x extra bytes starting at file offset 0x%x", static_cast<unsigned>(static_cast<int>(file_length) - end_offset),
                    static_cast<unsigned>(end_offset));
      log_.append(buf);
    }
    // The minimum extra paragraphs, after the last block: lastBlock.getEnd().add(1), each step
    // keeping the block's segment while it can.
    if (last) {
      const int extra = static_cast<std::uint16_t>(mz_.e_minalloc) << 4;
      if (extra > 0) {
        const std::uint32_t end_segment = program::segment_within(space_, last->end(), last->segment);
        const std::uint64_t data = last->end() + 1;
        (void)uninitialized_block("DATA", data, static_cast<std::uint64_t>(extra), program::segment_within(space_, data, end_segment));
      }
    }
    std::ranges::sort(blocks_, {}, &Block::start);
    return {};
  }

  /// MemoryBlockUtils.createUninitializedBlock: a failure is logged (by the item) and makes
  /// nothing.
  std::optional<Block> uninitialized_block(const std::string& name, std::uint64_t start, std::uint64_t length, std::uint32_t segment) {
    auto made = try_apply("block_uninitialized", {{"name", Value::text(name)},
                                                  {"address", Value::text(at(start))},
                                                  {"length", Value::integer(static_cast<std::int64_t>(length))},
                                                  {"flags", Value::integer(detail::kRead | detail::kWrite)},
                                                  {"comment", Value::text("")},
                                                  {"source", Value::text("mz")},
                                                  {"segment", Value::integer(segment)}});
    if (!made || made->as_text() == nullptr) return std::nullopt;
    Block b{name, start, length, segment, false, 0};
    blocks_.push_back(b);
    return b;
  }

  [[nodiscard]] std::uint8_t file_byte(std::int64_t offset) const {
    return std::to_integer<std::uint8_t>(provider_.bytes()[static_cast<std::size_t>(offset)]);
  }

  /// adjustSegmentStarts: where a block's first sixteen bytes hold a far return, everything up
  /// to it goes to the block before (the previous segment's code ran on into it); then the
  /// default tree is made again to match.
  Result<void> adjust_segment_starts() {
    for (std::size_t i = 1; i < blocks_.size(); ++i) {
      Block& block = blocks_[i];
      if (!block.initialized) continue;
      int index = 15;
      if (block.length <= 16) index = static_cast<int>(block.length) - 2;
      for (; index >= 0; --index) {
        if (file_byte(block.file_offset + index) != kFarReturn) continue;
        const std::uint64_t split = block.start + static_cast<std::uint64_t>(index) + 1;
        Block& before = blocks_[i - 1];
        if (auto r = try_apply("block_split_at", {{"address", Value::text(at(split))}}); !r) return std::unexpected(r.error());
        if (auto r = try_apply("block_join_at", {{"address", Value::text(at(before.start))}, {"other", Value::text(at(block.start))}}); !r) {
          return std::unexpected(r.error());
        }
        // The rest keeps the name and source; its comment, as a split's, is none.
        if (auto r = try_apply("block_set_at", {{"address", Value::text(at(split))}, {"name", Value::text(block.name)}, {"source", Value::text("mz")}}); !r) {
          return std::unexpected(r.error());
        }
        const std::uint64_t moved = split - block.start;
        before.length += moved;
        block.segment = program::segment_within(space_, split, block.segment);
        block.start = split;
        block.length -= moved;
        block.file_offset += static_cast<std::int64_t>(moved);
        break;
      }
    }
    apply("tree_remove", {{"name", Value::text("Program Tree")}});
    apply("tree_create", {{"name", Value::text("Program Tree")}});
    return {};
  }

  [[nodiscard]] const Block* block_containing(std::uint64_t a) const {
    for (const Block& b : blocks_) {
      if (b.contains(a)) return &b;
    }
    return nullptr;
  }

  /// A byte of memory now: a relocation's, else the file's under an initialized block.
  [[nodiscard]] std::optional<std::uint8_t> memory_byte(std::uint64_t a) const {
    const Block* b = block_containing(a);
    if (b == nullptr || !b->initialized) return std::nullopt;
    if (auto p = patched_.find(a); p != patched_.end()) return p->second;
    return file_byte(b->file_offset + static_cast<std::int64_t>(a - b->start));
  }

  void relocations() {
    for (const Fixup& f : fixups_) {
      bool applied = false;
      if (f.valid) {
        const Value::Bytes bytes{static_cast<std::uint8_t>(f.segment & 0xff), static_cast<std::uint8_t>((f.segment >> 8) & 0xff)};
        if (auto w = try_apply("write_bytes", {{"address", Value::text(at(f.address))}, {"hex", Value::bytes(bytes)}}); !w) {
          log_.append("Failed to apply relocation: " + shown(f.address, f.address_segment) + " (" + w.error().message + ")");
        } else {
          applied = true;
          patched_[f.address] = bytes[0];
          patched_[f.address + 1] = bytes[1];
        }
      }
      apply("relocation", {{"address", Value::text(at(f.address))},
                           {"status", Value::text(applied ? "applied" : "failure")},
                           {"type", Value::integer(0)},
                           {"values", Value::list({Value::integer(f.relocation.segment), Value::integer(f.relocation.offset), Value::integer(f.segment)})},
                           {"length", Value::integer(2)}});
    }
  }

  [[nodiscard]] std::uint64_t entry() const {
    return flat((kInitialSegment + mz_.e_cs) & 0xffff, static_cast<std::uint16_t>(mz_.e_ip));
  }

  void entry_point() {
    if (!try_apply("create_label", {{"address", Value::text(at(entry()))}, {"name", Value::text("entry")}})) {
      log_.append("Failed to process entry point");
      return;
    }
    apply("entry_point", {{"address", Value::text(at(entry()))}});
  }

  void register_value(const char* name, std::uint64_t start, std::uint64_t end, std::int64_t value) {
    apply("register_value", {{"address", Value::text(at(start))}, {"end", Value::text(at(end))}, {"register", Value::text(name)}, {"value", Value::integer(value)}});
  }

  /// processRegisters: SP and SS at the entry, CS for each block, and DS for each where the
  /// entry is a mov dx,imm16 (what DOS compilers set DS from).
  void registers() {
    const std::uint64_t e = entry();
    std::optional<std::int64_t> ds;
    if (const Block* b = block_containing(e); b != nullptr) {
      if (const auto first = memory_byte(e); first && *first == kMovDx) {
        // block.getBytes: what the block holds of the two, zeros past its end.
        std::uint8_t lo = 0, hi = 0;
        if (b->contains(e + 1)) lo = memory_byte(e + 1).value_or(0);
        if (b->contains(e + 2)) hi = memory_byte(e + 2).value_or(0);
        ds = static_cast<std::int64_t>(static_cast<std::int16_t>(lo | (hi << 8))) & 0xffff;
      }
    }
    register_value("SP", e, e, static_cast<std::uint16_t>(mz_.e_sp));
    register_value("SS", e, e, (mz_.e_ss + kInitialSegment) & 0xffff);
    for (const Block& b : blocks_) {
      register_value("CS", b.start, b.end(), b.segment);
      if (ds) register_value("DS", b.start, b.end(), *ds);
    }
  }

  void markup_headers() {
    const int size = header_bytes();
    auto made = try_apply("block_from_file", {{"name", Value::text("HEADER")},
                                               {"address", Value::text("OTHER:0")},
                                               {"file_bytes", Value::integer(0)},
                                               {"offset", Value::integer(0)},
                                               {"length", Value::integer(size)},
                                               {"overlay", Value::boolean(true)},
                                               {"flags", Value::integer(0)},
                                               {"comment", Value::text("")},
                                               {"source", Value::text("")}});
    if (!made || made->as_text() == nullptr) {
      log_.append("Failed to markup headers");
      return;
    }
    const std::string start = *made->as_text();
    const std::string space = start.substr(0, start.rfind(':'));
    const auto data = [&](std::uint64_t offset, const detail::StructType& type) {
      return try_apply("create_data", {{"address", Value::text(space + ":" + hex(offset))}, {"define", Value::object(type.fields())}, {"clear", Value::text("space")}});
    };
    detail::StructType header("/DOS/OLD_IMAGE_DOS_HEADER");
    header.add("char[2]", "e_magic", "Magic number");
    const char* const words[][2] = {{"e_cblp", "Bytes of last page"},
                                    {"e_cp", "Pages in file"},
                                    {"e_crlc", "Relocations"},
                                    {"e_cparhdr", "Size of header in paragraphs"},
                                    {"e_minalloc", "Minimum extra paragraphs needed"},
                                    {"e_maxalloc", "Maximum extra paragraphs needed"},
                                    {"e_ss", "Initial (relative) SS value"},
                                    {"e_sp", "Initial SP value"},
                                    {"e_csum", "Checksum"},
                                    {"e_ip", "Initial IP value"},
                                    {"e_cs", "Initial (relative) CS value"},
                                    {"e_lfarlc", "File address of relocation table"},
                                    {"e_ovno", "Overlay number"}};
    for (const auto& [name, comment] : words) header.add("word", name, comment);
    if (!data(0, header)) {
      log_.append("Failed to markup headers");
      return;
    }
    if (mz_.relocations.empty()) return;
    detail::StructType relocation("/DOS/OLD_IMAGE_DOS_RELOC");
    relocation.add("word", "offset").add("word", "segment");
    const std::uint64_t table = static_cast<std::uint16_t>(mz_.e_lfarlc);
    for (std::size_t i = 0; i < mz_.relocations.size(); ++i) {
      if (!data(table + i * 4, relocation)) {
        log_.append("Failed to markup headers");
        return;
      }
    }
  }

  const MzExecutable& mz_;
  const ByteProvider& provider_;
  ProgramSink& sink_;
  const program::AddressSpace& space_;
  MessageLog& log_;
  std::vector<Fixup> fixups_;
  std::vector<Block> blocks_;
  std::map<std::uint64_t, std::uint8_t> patched_;
};

class MzLoader final : public Loader {
 public:
  std::string_view name() const override { return kName; }
  Tier tier() const override { return Tier::GenericTarget; }
  int tier_priority() const override { return 60; }  // after PE's 50
  bool supports_libraries() const override { return true; }

  std::vector<LoadSpec> find_load_specs(const ByteProvider& provider, const Environment& environment) const override {
    std::vector<LoadSpec> specs;
    if (provider.length() < 4) return specs;
    const MzExecutable mz(provider);  // an IoError: not one
    if (!mz.dos_signature() || is_pe(provider) || is_ne(provider)) return specs;
    for (const lang::OpinionResult& r : environment.opinions.query(name(), std::to_string(mz.e_magic), "")) {
      if (environment.languages.find(r.language) == nullptr) continue;
      specs.push_back(LoadSpec{std::string(kName), 0, r.language, r.compiler_spec, r.preferred, true});
    }
    if (specs.empty()) specs.push_back(LoadSpec{std::string(kName), 0, "", "", true, true});
    return specs;
  }

  std::vector<Option> default_options(const ByteProvider& provider, const LoadSpec& spec, const Language* language,
                                      const ExistingProgram* into) const override {
    std::vector<Option> options = Loader::default_options(provider, spec, language, into);
    for (Option& o : library_options()) options.push_back(std::move(o));
    return options;
  }

  Result<void> load(const LoadRequest& request, ProgramFactory& programs) const override {
    if (!request.language.default_space().segmented) return fail(Errc::InvalidArgument, "Selected Language must have a segmented address space.");
    std::optional<MzExecutable> mz;
    try {
      mz.emplace(request.provider);
    } catch (const IoError& e) {
      return fail(Errc::Io, e.what());
    }
    ProgramIdentity identity;
    identity.name = request.program_name;
    identity.language = request.spec.language;
    identity.compiler_spec = request.spec.compiler_spec;
    identity.format = std::string(kName);
    auto sink = programs.create(identity);
    if (!sink) return std::unexpected(sink.error());
    (*sink)->attach("file", Attachment{request.provider.owner(), request.provider.bytes()});
    if (auto r = (*sink)->apply(detail::item("file_bytes", {{"name", Value::text(request.provider.name())},
                                                             {"attachment", Value::text("file")},
                                                             {"offset", Value::integer(0)},
                                                             {"size", Value::integer(static_cast<std::int64_t>(request.provider.length()))}}));
        !r) {
      return std::unexpected(r.error());
    }
    Builder builder(*mz, request.provider, **sink, request.language, request.log);
    if (auto r = builder.load(); !r) return r;
    // AbstractLibrarySupportLoader.doLoad: the processor's own blocks after the load.
    if (auto r = (*sink)->apply(detail::item("language_blocks", {})); !r) return std::unexpected(r.error());
    return {};
  }
};

}  // namespace

const Loader& detail::mz_loader() {
  static const MzLoader loader;
  return loader;
}

}  // namespace geryon::loaders
