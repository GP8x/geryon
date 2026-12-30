#include "external.hh"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <fstream>

#include "geryon/base/paths.hh"
#include "geryon/formats/bytes.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis::dwarf {

namespace fs = std::filesystem;

namespace {

/// A provider's IOException: the search ends with none.
struct SearchFailure {
  std::string message;
};

/// MemoryByteProvider over a block, as ElfInfoItem.readItemFromSection reads it: none where the
/// block isn't there or its bytes can't be read.
std::optional<std::vector<std::uint8_t>> block_named(const program::Program& program, std::string_view name) {
  for (const program::MemoryBlock& b : program.blocks()) {
    if (b.name != name) continue;
    if (!b.initialized() && !b.mapped()) return std::nullopt;
    std::vector<std::byte> bytes(b.length);
    if (!program.read_block(b, 0, bytes)) return std::nullopt;
    std::vector<std::uint8_t> out(bytes.size());
    std::ranges::transform(bytes, out.begin(), [](std::byte x) { return static_cast<std::uint8_t>(x); });
    return out;
  }
  return std::nullopt;
}

std::uint32_t u32(const std::vector<std::uint8_t>& b, std::size_t at, bool big) {
  std::uint32_t v = 0;
  for (std::size_t i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(b[at + (big ? 3 - i : i)]) << (8 * i);
  return v;
}

/// NoteGnuBuildId.fromProgram: an ElfNote read from the section (sane lengths, its name aligned to
/// 4), a GNU note with a description.
std::optional<std::vector<std::uint8_t>> build_id_note(const program::Program& program) {
  const auto b = block_named(program, ".note.gnu.build-id");
  if (!b || b->size() < 12) return std::nullopt;
  const bool big = program.big_endian();
  const std::uint32_t name_len = u32(*b, 0, big), desc_len = u32(*b, 4, big);
  // readNextUnsignedIntExact, then the sanity limits.
  if (name_len > 0x7fffffffU || desc_len > 0x7fffffffU || name_len > 1024 || desc_len > 1024 * 1024) return std::nullopt;
  std::size_t at = 12;
  if (at + name_len > b->size()) return std::nullopt;
  std::string name(reinterpret_cast<const char*>(b->data() + at), name_len);
  while (!name.empty() && name.back() == '\0') name.pop_back();  // trailing terminators dropped
  at += name_len;
  at = (at + 3) & ~std::size_t{3};
  if (at + desc_len > b->size()) return std::nullopt;
  if (name != "GNU" || desc_len == 0) return std::nullopt;  // NoteGnuBuildId.read's IOException
  return std::vector<std::uint8_t>(b->begin() + static_cast<std::ptrdiff_t>(at), b->begin() + static_cast<std::ptrdiff_t>(at + desc_len));
}

/// GnuDebugLink.fromProgram: an ASCII file name to its terminator, aligned to 4, then the CRC.
std::optional<DebugLink> debug_link(const program::Program& program) {
  const auto b = block_named(program, ".gnu_debuglink");
  if (!b) return std::nullopt;
  const auto nul = std::ranges::find(*b, std::uint8_t{0});
  if (nul == b->end()) return std::nullopt;  // an unterminated string
  DebugLink link;
  for (auto it = b->begin(); it != nul; ++it) link.filename.push_back(*it < 0x80 ? static_cast<char>(*it) : '?');
  std::size_t at = static_cast<std::size_t>(nul - b->begin()) + 1;
  at = (at + 3) & ~std::size_t{3};
  if (at + 4 > b->size()) return std::nullopt;
  link.crc = u32(*b, at, program.big_endian());
  return link;
}

/// FileUtilities.getSecureFile and the providers' check that the file is directly in `dir`.
fs::path secure_file(const fs::path& dir, const std::string& name) {
  const fs::path file = dir / name;
  const fs::path base = dir.lexically_normal();
  const fs::path normal = file.lexically_normal();
  const auto mismatch = std::mismatch(base.begin(), base.end(), normal.begin(), normal.end());
  if (mismatch.first != base.end() && !(std::next(mismatch.first) == base.end() && mismatch.first->empty())) {
    throw SearchFailure{"Path traversal detected! '" + name + "' escapes '" + dir.string() + "'"};
  }
  if (name.find('/') != std::string::npos || name == ".." || name.empty()) throw SearchFailure{"Unsupported path specified in debug file: " + name};
  return file;
}

bool is_file(const fs::path& p) {
  std::error_code ec;
  return fs::is_regular_file(p, ec);
}
bool is_dir(const fs::path& p) {
  std::error_code ec;
  return fs::is_directory(p, ec);
}

/// Undefined.isUndefined: the default type, an UndefinedN, or an array of either.
bool undefined_type(const program::DataTypeManager& types, std::int64_t id) {
  const auto plain = [&](std::int64_t t) {
    const std::string name = types.name(t);
    return name == "undefined" || (name.size() == 10 && name.starts_with("undefined") && name[9] >= '1' && name[9] <= '8');
  };
  if (plain(id)) return true;
  const program::DataTypeRecord* r = types.find(id);
  return r != nullptr && r->kind == program::TypeKind::Array && plain(r->target);
}

/// Of the data type at `a`, none defined there being the default type.
bool undefined_at(const listing::ListingModel& m, program::Address a) {
  const auto id = m.data_type_id_at(a);
  return !id || undefined_type(m.types(), *id);
}

std::uint32_t crc_or_fail(const fs::path& file) {
  auto crc = file_crc(file);
  if (!crc) throw SearchFailure{crc.error().message};
  return *crc;
}

/// One provider, as DebugInfoProviderRegistry makes it from its name.
struct Provider {
  enum class Kind { SameDir, DebugLink, BuildId, DebugInfoD, Http } kind;
  fs::path dir;
  bool known = true;  ///< SameDir: the program has an import location
};

std::optional<Provider> provider_named(const std::string& name, const DebugFileSearch& search) {
  if (name.starts_with("disabled://")) return std::nullopt;  // neither a file nor a stream provider
  if (name.starts_with("debuglink://")) return Provider{Provider::Kind::DebugLink, fs::path(name.substr(12))};
  if (name == ".") return Provider{Provider::Kind::SameDir, search.program_dir.value_or(fs::path()), search.program_dir.has_value()};
  if (name.starts_with("build-id://")) return Provider{Provider::Kind::BuildId, fs::path(name.substr(11))};
  if (name.starts_with("debuginfod-dir://")) {
    const std::string dir = name.substr(17);
    if (dir == "$DEBUGINFOD_CLIENT_CACHE") return Provider{Provider::Kind::DebugInfoD, search.cache_home / "debuginfod_client"};
    if (dir == "$DEFAULT") return Provider{Provider::Kind::DebugInfoD, search.geryon_cache / "debuginfo-cache"};
    return Provider{Provider::Kind::DebugInfoD, fs::path(dir)};
  }
  if (name.starts_with("http://") || name.starts_with("https://")) return Provider{Provider::Kind::Http, {}};
  return std::nullopt;
}

/// LocalDirDebugLinkProvider.findFile: the file in the directory with the right CRC, else in each
/// subdirectory (not a symlink) as the directory lists them.
std::optional<fs::path> find_link(const fs::path& dir, const DebugLink& link) {
  const fs::path file = dir / link.filename;
  if (is_file(file) && crc_or_fail(file) == link.crc) return file;
  std::error_code ec;
  for (const fs::directory_entry& e : fs::directory_iterator(dir, ec)) {
    std::error_code ec2;
    if (!e.is_directory(ec2) || e.is_symlink(ec2)) continue;
    if (auto found = find_link(e.path(), link)) return found;
  }
  return std::nullopt;
}

std::optional<fs::path> ask(const Provider& p, const ExternalDebugInfo& info) {
  switch (p.kind) {
    case Provider::Kind::DebugInfoD: {
      // LocalDirDebugInfoDProvider.getFile: <root>/<build-id>/debuginfo.
      const auto* id = std::get_if<BuildId>(&info);
      if (id == nullptr || !is_dir(p.dir)) return std::nullopt;
      const fs::path file = p.dir / id->hex() / "debuginfo";
      return is_file(file) ? std::optional(file) : std::nullopt;
    }
    case Provider::Kind::SameDir: {
      if (const auto* link = std::get_if<DebugLink>(&info)) {
        // Not searched recursively, and a symlink is refused.
        const fs::path file = secure_file(p.dir, link->filename);
        std::error_code ec;
        if (fs::is_symlink(file, ec)) throw SearchFailure{"Unsupported symlink specified as debug file: " + link->filename};
        if (is_file(file) && crc_or_fail(file) == link->crc) return file;
        return std::nullopt;
      }
      const fs::path file = secure_file(p.dir, std::get<BuildId>(info).hex() + ".debug");
      std::error_code ec;
      if (fs::is_symlink(file, ec)) throw SearchFailure{"Unsupported symlink specified as debug file: " + std::get<BuildId>(info).hex() + ".debug"};
      return is_file(file) ? std::optional(file) : std::nullopt;
    }
    case Provider::Kind::DebugLink: {
      const auto* link = std::get_if<DebugLink>(&info);
      if (link == nullptr || !is_dir(p.dir)) return std::nullopt;
      (void)secure_file(p.dir, link->filename);
      return find_link(p.dir, *link);
    }
    case Provider::Kind::BuildId: {
      // BuildIdDebugFileProvider: <root>/<first two hex digits>/<the rest>.debug.
      const auto* id = std::get_if<BuildId>(&info);
      if (id == nullptr) return std::nullopt;
      const std::string hex = id->hex();
      if (hex.size() < 4) return std::nullopt;
      const fs::path file = p.dir / hex.substr(0, 2) / (hex.substr(2) + ".debug");
      return is_file(file) ? std::optional(file) : std::nullopt;
    }
    case Provider::Kind::Http: return std::nullopt;  // servers are never asked
  }
  return std::nullopt;
}

}  // namespace

std::string BuildId::hex() const {
  std::string out;
  char buf[3];
  for (const std::uint8_t b : id) {
    std::snprintf(buf, sizeof buf, "%02x", b);
    out += buf;
  }
  return out;
}

std::vector<ExternalDebugInfo> external_debug_infos(const program::Program& program) {
  std::vector<ExternalDebugInfo> out;
  if (auto id = build_id_note(program); id && id->size() >= 20) out.emplace_back(BuildId{std::move(*id)});
  if (auto link = debug_link(program); link && !link->filename.empty()) out.emplace_back(std::move(*link));
  return out;
}

Result<std::optional<fs::path>> find_debug_file(const std::vector<ExternalDebugInfo>& infos, const DebugFileSearch& search) {
  // fromPrefs: the storage if its name makes a debuginfod directory, else $DEFAULT; then the
  // providers named, else the program's import location and the debuginfod client's cache.
  std::vector<Provider> providers;
  if (auto storage = provider_named(search.storage, search); storage && storage->kind == Provider::Kind::DebugInfoD) {
    providers.push_back(*storage);
  } else {
    providers.push_back(*provider_named("debuginfod-dir://$DEFAULT", search));
  }
  std::vector<Provider> named;
  for (const std::string& name : search.providers) {
    if (name.find_first_not_of(" \t\r\n") == std::string::npos) continue;
    if (auto p = provider_named(name, search)) named.push_back(*p);
  }
  if (named.empty()) {
    named.push_back(*provider_named(".", search));
    named.push_back(*provider_named("debuginfod-dir://$DEBUGINFOD_CLIENT_CACHE", search));
  }
  providers.insert(providers.end(), named.begin(), named.end());
  try {
    for (const ExternalDebugInfo& info : infos) {
      for (const Provider& p : providers) {
        if (p.kind == Provider::Kind::SameDir && !p.known) continue;
        if (auto found = ask(p, info)) return std::optional(*found);
      }
    }
  } catch (const SearchFailure& e) {
    return fail(Errc::Io, e.message);
  }
  return std::optional<fs::path>{};
}

Result<std::uint32_t> file_crc(const fs::path& file) {
  std::ifstream in(file, std::ios::binary);
  if (!in) return fail(Errc::Io, file.string() + " (No such file or directory)");
  uLong crc = crc32(0L, Z_NULL, 0);
  std::array<char, 64 * 1024> buf{};
  while (in) {
    in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    const std::streamsize n = in.gcount();
    if (n > 0) crc = crc32(crc, reinterpret_cast<const Bytef*>(buf.data()), static_cast<uInt>(n));
  }
  return static_cast<std::uint32_t>(crc);
}

std::optional<fs::path> dsym_for(const program::Program& program) {
  const auto exe = program.option("Program Information", "Executable Location");
  if (!exe || exe->empty()) return std::nullopt;
  const fs::path path(*exe);
  const std::string name = path.filename().string();
  const fs::path file = path.parent_path() / (name + ".dSYM") / "Contents" / "Resources" / "DWARF" / name;
  return is_file(file) ? std::optional(file) : std::nullopt;
}

std::optional<SectionSet> dsym_sections(const fs::path& file) {
  auto provider = formats::ByteProvider::open(file);
  if (!provider) return std::nullopt;
  try {
    formats::BinaryReader r(*provider, true);
    const std::uint32_t magic = r.u32(0);
    bool big = false, wide = false;
    if (magic == 0xfeedface || magic == 0xfeedfacf) {
      wide = magic == 0xfeedfacf;
    } else if (magic == 0xcefaedfe || magic == 0xcffaedfe) {
      big = true;
      wide = magic == 0xcffaedfe;
    } else {
      return std::nullopt;  // MachHeader refuses it (a universal file among them)
    }
    formats::BinaryReader h(*provider, !big);
    const std::uint32_t ncmds = h.u32(16);
    std::uint64_t at = wide ? 32 : 28;
    std::map<std::string, std::pair<std::uint64_t, std::uint64_t>> by_name;  // offset, size
    for (std::uint32_t c = 0; c < ncmds; ++c) {
      const std::uint32_t cmd = h.u32(at), size = h.u32(at + 4);
      if (size < 8) return std::nullopt;
      if (cmd == 0x1 || cmd == 0x19) {  // LC_SEGMENT, LC_SEGMENT_64
        const bool seg64 = cmd == 0x19;
        const std::uint32_t nsects = h.u32(at + (seg64 ? 64 : 48));
        std::uint64_t s = at + (seg64 ? 72 : 56);
        for (std::uint32_t i = 0; i < nsects; ++i) {
          std::string name = h.fixed_ascii_string(s, 16);
          const std::uint64_t sect_size = seg64 ? h.u64(s + 40) : h.u32(s + 36);
          const std::uint64_t offset = h.u32(s + (seg64 ? 48 : 40));
          name.erase(0, name.find_first_not_of('_'));
          by_name[name] = {offset, sect_size};  // a later one of the name takes its place
          s += seg64 ? 80 : 68;
        }
      }
      at += size;
    }
    const auto find = [&](const std::string& name) -> const std::pair<std::uint64_t, std::uint64_t>* {
      if (auto it = by_name.find(name); it != by_name.end()) return &it->second;
      if (name.size() > 14) {
        if (auto it = by_name.find(name.substr(0, 14)); it != by_name.end()) return &it->second;
      }
      return nullptr;
    };
    if (find("debug_info") == nullptr || find("debug_abbrev") == nullptr) return std::nullopt;
    SectionSet out;
    for (const std::string_view name : section_names()) {
      const auto* s = find(std::string(name));
      if (s == nullptr) continue;
      out.found.emplace(std::string(name), formats::ByteProvider::from_bytes(h.bytes(s->first, s->second), std::string(name)));
    }
    return out;
  } catch (const formats::IoError&) {
    return std::nullopt;
  }
}

std::string local_fsrl(const fs::path& file) { return "file://" + fs::absolute(file).lexically_normal().string(); }

Result<std::optional<std::string>> copy_external_symbols(edit::Editor& editor, listing::ListingModel& model, const listing::ListingModel& external) {
  const program::Program& program = model.program();
  // isSameMemmap: each executable block there, of the same name and size.
  for (const program::MemoryBlock& b : program.blocks()) {
    if ((b.flags & program::MemoryBlock::Execute) == 0) continue;
    const program::MemoryBlock* other = external.program().block_at({external.program().addresses().find(b.start.space->name), b.start.offset});
    if (other == nullptr || other->name != b.name || other->length != b.length) return std::optional<std::string>{};
  }
  const program::SymbolTable& ext = external.symbols();
  const int imported = model.symbols().imported_source;
  for (const auto& [address, list] : external.symbols_by_address()) {
    const program::Symbol* s = external.primary_symbol(address);
    if (s == nullptr) continue;
    // shouldCopyExtSymbol: not in a library.
    if (const program::Symbol* parent = ext.find(ext.parent_namespace(*s)); parent != nullptr && parent->type == ext.library_type) continue;
    // DiffUtility.getCompatibleMemoryAddress: the same offset in the space of that name.
    const program::AddressSpace* space = program.addresses().find(address.space->name);
    if (space == nullptr || !space->is_memory()) continue;
    const program::Address local{space, address.offset};
    const std::string name = ext.name(*s);
    const auto label = [&]() -> Result<void> {
      // addLabelIfNeeded
      for (const listing::ListingModel::StoredSymbol& there : model.symbols_at(local)) {
        if (there.name == name) return {};
      }
      auto made = editor.create_label(local, name, 0, imported);
      if (!made) return std::unexpected(made.error());
      return {};
    };
    if (s->type == ext.function_type) {
      const program::Function* f = external.function_at(address);
      if (f == nullptr || f->thunked) continue;
      if (const program::Function* existing = model.function_at(local)) {
        if (model.symbols().name(*existing->symbol) != name) {
          if (auto r = label(); !r) return std::optional<std::string>("Error while copying external debug file symbols\n" + r.error().message);
        }
      } else if (auto made = editor.create_function(local, {{local, local}}, name, 0, imported); !made) {
        return std::optional<std::string>("Error while copying external debug file symbols\n" + made.error().message);
      }
      continue;
    }
    if (s->type != ext.label_type) continue;
    // getObject(): the code unit there, which has to be data.
    const auto unit = external.defined_unit(address);
    if (unit && unit->instruction) continue;
    if (external.program().block_at(address) == nullptr) continue;
    const bool undefined = !unit || undefined_at(external, address);
    const int length = unit ? static_cast<int>(unit->last.offset - unit->first.offset + 1) : 1;
    if (undefined) {
      // DataUtilities.isUndefinedRange(start, start + length): one past the data, in one block.
      const program::Address end{space, local.offset + static_cast<std::uint64_t>(length)};
      const program::MemoryBlock* block = program.block_at(local);
      bool clear = block != nullptr && end.offset >= local.offset && end.offset <= block->end().offset;
      if (clear) {
        if (const auto first = model.defined_unit(local); first && (first->instruction || !undefined_at(model, first->first))) clear = false;
        for (const listing::ListingModel::DefinedUnit& u : model.defined_units(local, end)) {
          if (u.instruction || !undefined_at(model, u.first)) clear = false;
        }
      }
      if (clear) {
        const std::string type = length <= 8 ? "undefined" + std::to_string(length) : "undefined1[" + std::to_string(length) + "]";
        auto t = editor.parse_type(type);
        if (!t) return std::unexpected(t.error());
        if (auto r = editor.apply_data(local, *t, model, edit::ClearData::Undefined); !r) {
          return std::optional<std::string>("Error while copying external debug file symbols\n" + r.error().message);
        }
      }
    }
    if (auto r = label(); !r) return std::optional<std::string>("Error while copying external debug file symbols\n" + r.error().message);
  }
  return std::optional<std::string>{};
}

}  // namespace geryon::analysis::dwarf
