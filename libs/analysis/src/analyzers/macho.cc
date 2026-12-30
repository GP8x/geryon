// The Mach-O analyzers: MachoConstructorDestructorAnalyzer and CFStringAnalyzer (FileFormats'
// ghidra.macosx.analyzers) lay down a Mach-O's __constructor and __destructor pointers and its
// __cfstring structures, each string labeled and commented; MachoFunctionStartsAnalyzer makes
// functions where the LC_FUNCTION_STARTS load command says they start, reading the header from the
// program's original file bytes.

#include <cstdint>
#include <exception>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "analyzers.hh"
#include "geryon/analysis/commands.hh"
#include "geryon/analysis/pseudo.hh"
#include "geryon/edit/editor.hh"
#include "geryon/formats/bytes.hh"
#include "geryon/formats/macho/macho_header.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using program::AddressSet;

constexpr std::string_view kMachO = "Mac OS X Mach-O";  // MachoLoader.MACH_O_NAME
constexpr std::string_view kDyldCache = "DYLD Cache";   // DyldCacheLoader.DYLD_CACHE_NAME

/// Program.getExecutableFormat.
std::string executable_format(const program::Program& p) { return p.option("Program Information", "Executable Format").value_or(""); }

/// What a create or a label can fail with that Java throws as a checked exception
/// (CodeUnitInsertionException, InvalidInputException): anything but the database's own errors.
bool refused(const Error& e) { return e.code != Errc::Io && e.code != Errc::Internal; }

/// MessageLog.appendException: ReflectionUtilities.stackTraceToString, the message on its own line
/// and then the exception as printStackTrace starts it, its frames left out.
std::string exception_text(std::string_view java_class, const std::string& message) {
  return message + "\n" + std::string(java_class) + ": " + message + "\n";
}

/// Address.add(displacement) (addNoWrap): none where it leaves the space, Java's
/// AddressOutOfBoundsException.
std::optional<Address> add(Address a, std::int64_t displacement) {
  const std::uint64_t max = a.space->max_offset();
  if (displacement >= 0) {
    const auto d = static_cast<std::uint64_t>(displacement);
    if (d > max - a.offset) return std::nullopt;
    return Address{a.space, a.offset + d};
  }
  const std::uint64_t d = 0 - static_cast<std::uint64_t>(displacement);
  if (d > a.offset) return std::nullopt;
  return Address{a.space, a.offset - d};
}

/// The unsigned value of `size` bytes at `a` in the program's byte order; none where memory there
/// can't be read (MemBuffer's MemoryAccessException).
std::optional<std::uint64_t> read_value(listing::ListingModel& model, Address a, int size) {
  const std::vector<std::uint8_t> bytes = model.bytes(a, size);
  if (static_cast<int>(bytes.size()) != size) return std::nullopt;
  const bool big = model.program().big_endian();
  std::uint64_t v = 0;
  for (int i = 0; i < size; ++i) v |= std::uint64_t{bytes[static_cast<std::size_t>(big ? size - 1 - i : i)]} << (8 * i);
  return v;
}

/// MachoConstructorDestructorAnalyzer.
class ConstructorDestructorAnalyzer final : public Analyzer {
 public:
  ConstructorDestructorAnalyzer()
      : Analyzer("Mach-O Constructor/Destructor", "Creates pointers to global constructors and destructors in a Mach-O file.", AnalyzerType::Byte) {
    set_priority(priority::kFormat);
  }

  /// canAnalyze and getDefaultEnablement: checkIfValid.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return !blocks(p).empty(); }
  [[nodiscard]] bool default_enabled(const program::Program& p) const override { return !blocks(p).empty(); }

  /// Pointers from each block's start until one can't be made (a CodeUnitInsertionException ends
  /// the block) or the next would start at or past the block's last byte. Always false.
  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet&) override {
    for (const auto& [start, end] : blocks(manager.program())) {
      Address current = start;
      while (!manager.monitor().canceled()) {
        if (current >= end) break;
        bool made = false;
        auto r = manager.step(name(), [&]() -> Result<void> {
          edit::TypeSpec pointer;  // new PointerDataType()
          pointer.kind = edit::TypeSpec::Kind::Pointer;
          auto created = manager.editor().create_data(current, pointer, manager.model());
          if (!created && !refused(created.error())) return created;
          made = created.has_value();
          return {};
        });
        if (!r) return std::unexpected(r.error());
        const auto unit = manager.model().defined_unit(current);
        if (!made || !unit) break;
        const auto next = add(current, static_cast<std::int64_t>(unit->last.offset - unit->first.offset + 1));
        if (!next) break;
        current = *next;
      }
    }
    return false;
  }

 private:
  /// getBlocks: a Mach-O's blocks named __constructor or __destructor, in address order.
  static std::vector<std::pair<Address, Address>> blocks(const program::Program& p) {
    std::vector<std::pair<Address, Address>> out;
    if (executable_format(p) != kMachO) return out;
    for (const program::MemoryBlock& b : p.blocks()) {
      if (b.name == "__constructor" || b.name == "__destructor") out.emplace_back(b.start, b.end());
    }
    return out;
  }
};

/// CFStringAnalyzer.
class CFStringAnalyzer final : public Analyzer {
 public:
  CFStringAnalyzer() : Analyzer("CFStrings", "Parses CFString section in MachO files and inserts helpful EOL comment on all xrefs", AnalyzerType::Byte) {
    set_priority(priority::kFormat + 1);  // FORMAT_ANALYSIS.after()
  }

  /// canAnalyze and getDefaultEnablement: isMachOAndContainsCFStrings.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override { return mach_o_with_cfstrings(p); }
  [[nodiscard]] bool default_enabled(const program::Program& p) const override { return mach_o_with_cfstrings(p); }

  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet&) override {
    const program::Program& p = manager.program();
    listing::ListingModel& model = manager.model();
    edit::Editor& ed = manager.editor();
    // getDataType: a cfstringStruct of the program's pointer size.
    const bool is64 = p.pointer_size() == 8;
    const int word = is64 ? 8 : 4;
    const int length = 4 * word;
    // Memory.getBlock(name): the first block of that name.
    const program::MemoryBlock* found = nullptr;
    for (const program::MemoryBlock& b : p.blocks()) {
      if (b.name == "__cfstring") {
        found = &b;
        break;
      }
    }
    if (found == nullptr) return false;
    Address current = found->start;
    const Address end = found->end();
    if (auto r = manager.step(name(), [&]() -> Result<void> { return ed.clear_code_units(current, end, true, model); }); !r) return std::unexpected(r.error());

    std::optional<std::int64_t> type;  // the structure, once it's been resolved
    while (!manager.monitor().canceled()) {
      // currentAddress.add: past the space's end, an AddressOutOfBoundsException out of the analyzer.
      const auto struct_end = add(current, length - 1);
      if (!struct_end) return fail(Errc::InvalidArgument, "the __cfstring block ends the address space");
      if (*struct_end > end) break;
      // createData(currentAddress, dataType), the structure resolved the first time. It's resolved
      // a step ahead, so that the data made of it sees its pointer and refers to the string
      // (CodeManager.addDataReferences). Java resolves it only once the data fits; here the
      // block's just been cleared and the structure ends in it, so the first one always does.
      if (!type) {
        auto r = manager.step(name(), [&]() -> Result<void> {
          auto defined = define_struct(ed, is64);
          if (!defined) return std::unexpected(defined.error());
          type = *defined;
          return {};
        });
        if (!r) return std::unexpected(r.error());
      }
      std::optional<Error> insertion;
      auto r = manager.step(name(), [&]() -> Result<void> {
        auto created = ed.create_data(current, edit::TypeSpec::stored(*type), model);
        if (!created && refused(created.error())) insertion = created.error();
        return created;
      });
      if (insertion) {
        manager.log(name(), exception_text("ghidra.program.model.util.CodeUnitInsertionException", insertion->message));
        return false;
      }
      if (!r) return std::unexpected(r.error());
      // The body, each `continue` of which goes on to the next structure (the finally).
      if (auto body = string_at(manager, current, word); !body) return std::unexpected(body.error());
      const auto next = add(current, length);
      if (!next) break;
      current = *next;
    }
    return true;
  }

 private:
  /// isMachOAndContainsCFStrings.
  static bool mach_o_with_cfstrings(const program::Program& p) {
    const std::string format = executable_format(p);
    if (format != kMachO && format != kDyldCache && format != "Extracted DYLD Component") return false;
    for (const program::MemoryBlock& b : p.blocks()) {
      if (b.name == "__cfstring") return true;
    }
    return false;
  }

  /// getDataType resolved: StructureDataType("cfstringStruct", 0) of two QWORDs, an 8-byte
  /// pointer and an 8-byte long on a 64-bit program, else two DWORDs, a pointer and an int.
  static Result<std::int64_t> define_struct(edit::Editor& ed, bool is64) {
    edit::TypeDefinition definition;
    definition.what = edit::DefinedType::What::Structure;
    definition.name = "cfstringStruct";
    edit::TypeSpec pointer;  // PointerDataType.dataType
    pointer.kind = edit::TypeSpec::Kind::Pointer;
    for (const char* builtin : {is64 ? "qword" : "dword", is64 ? "qword" : "dword", "", is64 ? "long" : "int"}) {
      edit::TypeMember member;
      if (*builtin == '\0') {
        member.type = pointer;
      } else {
        auto t = ed.builtin_type(builtin);
        if (!t) return std::unexpected(t.error());
        member.type = *t;
      }
      definition.members.push_back(std::move(member));
    }
    return ed.define_type(definition);
  }

  /// The loop's body after the structure at `at` is made: its string (component 2) found or made
  /// a string, the repeatable comment set, and the label made primary.
  Result<void> string_at(Manager& manager, Address at, int word) {
    listing::ListingModel& model = manager.model();
    edit::Editor& ed = manager.editor();
    const program::Program& p = manager.program();
    // getComponent(2).getValue() and getComponent(3).getValue(): the pointer's address and the
    // length, a signed scalar taken as an int.
    const auto stored = read_value(model, Address{at.space, at.offset + 2 * static_cast<std::uint64_t>(word)}, word);
    const std::optional<Address> str = stored ? program::pointer_address(p, at, *stored, word) : std::nullopt;
    const auto length_value = read_value(model, Address{at.space, at.offset + 3 * static_cast<std::uint64_t>(word)}, word);
    if (!str || !length_value) {
      // A pointer or scalar without a value is null in Java, and what's done with it throws a
      // NullPointerException out of the analyzer.
      return fail(Errc::InvalidArgument, "cfstringStruct at " + program::ghidra_address_string(at) + " has no string address or length");
    }
    const int length = word == 8 ? static_cast<std::int32_t>(*length_value)
                                 : static_cast<std::int32_t>(static_cast<std::uint32_t>(*length_value));
    // Listing.getDataAt(strAddress): defined data starting there, or an undefined byte that's in
    // memory and in no code unit; else nothing, and on to the next.
    if (p.block_at(*str) == nullptr) return {};
    if (const auto unit = model.defined_unit(*str); unit && (unit->instruction || unit->first != *str)) return {};
    std::optional<std::u32string> value = string_value(model, *str);
    if (!value) {
      // Not a String: cleared over its length and one more byte, and made a StringDataType.
      // What either throws is logged (strAddress.add's AddressOutOfBoundsException, the clear's
      // IllegalArgumentException for a negative length, the create's CodeUnitInsertionException),
      // and what was there is still no String.
      const Address from = *str;
      const auto last = add(from, length);
      bool made = false;
      if (last && *last >= from) {
        if (auto r = manager.step(name(), [&]() -> Result<void> { return ed.clear_code_units(from, *last, true, model); }); !r) return r;
        auto r = manager.step(name(), [&]() -> Result<void> {
          auto type = ed.builtin_type("string");
          if (!type) return std::unexpected(type.error());
          auto created = ed.create_data(from, *type, model);
          if (!created && !refused(created.error())) return created;
          made = created.has_value();
          return {};
        });
        if (!r) return r;
      }
      if (!made) {
        manager.log(name(), "Error creating string at address " + program::ghidra_address_string(from));
        return {};
      }
      value = string_value(model, from);
      if (!value) return {};
    }
    const std::u16string text = utf16(*value);
    const std::string symbol = make_label(text);
    const std::string comment = make_comment(text);
    if (auto r = manager.step(name(), [&]() -> Result<void> { return ed.set_comment(at, edit::CommentKind::Repeatable, "\"" + comment + "\",00"); }); !r) return r;
    // SymbolTable.getGlobalSymbol(name, address): a global symbol of that name there already.
    if (const auto it = model.symbols_by_address().find(at); it != model.symbols_by_address().end()) {
      for (const program::Symbol* s : it->second) {
        if (s->parent == 0 && s->stored_name == symbol) return {};
      }
    }
    std::optional<Error> invalid;
    auto r = manager.step(name(), [&]() -> Result<void> {
      auto id = ed.create_label(at, symbol, 0, ed.analysis_source());
      if (!id) {
        if (refused(id.error())) invalid = id.error();
        return std::unexpected(id.error());
      }
      auto primary = ed.set_primary(*id);
      if (!primary) return std::unexpected(primary.error());
      return {};
    });
    if (invalid) {
      // An InvalidInputException is logged, and the loop goes on.
      manager.log(name(), exception_text("ghidra.util.exception.InvalidInputException", invalid->message));
      return {};
    }
    return r;
  }

  /// Data.getValue as a String: the string value of string data starting at `a`; none for
  /// anything else (an undefined byte's Scalar, other data's value, no value at all).
  static std::optional<std::u32string> string_value(listing::ListingModel& model, Address a) {
    const auto unit = model.defined_unit(a);
    if (!unit || unit->instruction || unit->first != a) return std::nullopt;
    const auto& all = model.defined_data();
    const auto it = all.find(a);
    if (it == all.end()) return std::nullopt;
    const program::StringData s = program::string_data(model.program(), model.types(), model.data_settings(), it->second);
    if (!s.is_string) return std::nullopt;
    return s.value;
  }

  /// A String's chars: UTF-16 code units.
  static std::u16string utf16(const std::u32string& s) {
    std::u16string out;
    for (const char32_t c : s) {
      if (c > 0xffff) {
        const char32_t v = c - 0x10000;
        out.push_back(static_cast<char16_t>(0xd800 + (v >> 10)));
        out.push_back(static_cast<char16_t>(0xdc00 + (v & 0x3ff)));
      } else {
        out.push_back(static_cast<char16_t>(c));
      }
    }
    return out;
  }

  /// makeComment: tab, newline and carriage return escaped, other printable ASCII as it is, and a
  /// dot for anything else.
  static std::string make_comment(const std::u16string& s) {
    std::string out;
    for (const char16_t c : s) {
      if (c == '\t') {
        out += "\\t";
      } else if (c == '\n') {
        out += "\\n";
      } else if (c == '\r') {
        out += "\\r";
      } else {
        out += c >= 0x20 && c < 0x80 ? static_cast<char>(c) : '.';
      }
    }
    return out;
  }

  /// makeLabel: "cf_" and the string's characters from 0x21 to 0x7f; for one with none, what
  /// it's all made of (tabs, newlines, carriage returns or spaces, else a dot), or "format(s)"
  /// where it's mixed. An empty string's is cf_"".
  static std::string make_label(const std::u16string& s) {
    if (s.empty()) return "cf_\"\"";
    std::string out;
    for (const char16_t c : s) {
      if (c > 0x20 && c < 0x80) out.push_back(static_cast<char>(c));
    }
    if (out.empty()) {
      // doesStringContainAllSameChars.
      bool same = true;
      for (const char16_t c : s) same = same && c == s.front();
      if (!same) {
        out = "format(s)";
      } else {
        switch (s.front()) {
          case '\t': out = "tab(s)"; break;
          case '\n': out = "newline(s)"; break;
          case '\r': out = "creturn(s)"; break;
          case ' ': out = "space(s)"; break;
          default: out = "."; break;
        }
      }
    }
    return "cf_" + out;
  }
};

/// MachoFunctionStartsAnalyzer.
class FunctionStartsAnalyzer final : public Analyzer {
 public:
  FunctionStartsAnalyzer()
      : Analyzer("Mach-O Function Starts", "An analyzer for discovering functions via the Mach-O LC_FUNCTION_STARTS load command", AnalyzerType::Byte) {
    set_default_enabled(true);
    // Some function starts have been observed not to be real functions: it runs after the rest.
    set_priority(priority::kFunctionId + 1);  // FUNCTION_ID_ANALYSIS.after()
    add_option({kBookmarkNew, false, "Create a bookmark for each function sucessfully created by this analyzer", {}});
    add_option({kBookmarkFailed, false, "Create a bookmark for each function that this analyzer failed to create", {}});
    add_option({kBookmarkSkipped, false, "Create a bookmark for each function that this analyzer skipped", {}});
    add_option({kUsePseudo, true, "Use the PseudoDisassembler to evaluate function start addresses (disable to troubleshoot)", {}});
  }

  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    const std::string format = executable_format(p);
    return format == kDyldCache || format == kMachO;
  }

  [[nodiscard]] Result<bool> added(Manager& manager, const AddressSet& set) override {
    const program::Program& p = manager.program();
    if (executable_format(p) == kDyldCache) {
      // analyzeDyldCacheFunctionStarts reads the cache's headers and each image's Mach-O header
      // in the split cache: the dyld shared cache reader is the loaders' until DyldCacheLoader
      // comes, so a DYLD Cache program, which only Ghidra's import makes, isn't analyzed.
      manager.log(name(), "DYLD Cache programs aren't analyzed yet");
      return false;
    }
    // analyzeMachoFunctionStarts: the header parsed from the first file bytes (FileBytesProvider,
    // the original bytes); whatever's thrown on the way, MachException, IOException or not, is
    // false.
    if (p.file_bytes().empty()) return false;
    const program::FileBytes& fb = p.file_bytes().front();
    std::vector<std::byte> original(static_cast<std::size_t>(fb.size));
    if (auto r = p.read_file_bytes(fb, 0, original, false); !r) return std::unexpected(r.error());
    const formats::ByteProvider provider = formats::ByteProvider::from_bytes(std::move(original), fb.name);
    std::optional<formats::macho::MachHeader> header;
    try {
      header.emplace(provider);
    } catch (const std::bad_alloc&) {
      throw;
    } catch (const std::exception&) {
      return false;
    }
    auto done = function_starts(manager, *header, set);
    if (!done) return std::unexpected(done.error());
    return *done;
  }

 private:
  static constexpr const char* kBookmarkNew = "Bookmark new functions";
  static constexpr const char* kBookmarkFailed = "Bookmark failed functions";
  static constexpr const char* kBookmarkSkipped = "Bookmark skipped functions";
  static constexpr const char* kUsePseudo = "Use PseudoDisassembler";

  /// analyzeFunctionStarts: each start of each LC_FUNCTION_STARTS, from the __TEXT segment's
  /// address, looked at and disassembled and made a function. False where Java's would have thrown.
  Result<bool> function_starts(Manager& manager, const formats::macho::MachHeader& header, const AddressSet& set) {
    using formats::macho::LoadCommand;
    listing::ListingModel& model = manager.model();
    const formats::macho::LoadCommand* text = header.segment("__TEXT");
    if (text == nullptr) return true;
    // AddressSpace.getAddress(vmaddr): out of the default space is an AddressOutOfBoundsException.
    const program::AddressSpace* space = manager.program().addresses().default_space();
    if (space->bits < 64 && text->vmaddr > space->max_offset()) return false;
    const Address text_at{space, text->vmaddr};
    PseudoDisassembler pseudo(model);
    // Disassembler.getDisassembler(program, monitor, null): one for every start, its context kept.
    std::map<Address, program::ContextValue> future;
    edit::DisassembleOptions options;
    options.future = &future;
    for (const LoadCommand& cmd : header.commands()) {
      if (cmd.kind != LoadCommand::Kind::FunctionStarts) continue;
      // findFunctionStartAddrs: each ULEB128 added to the last, from the segment's address; one
      // out of the space throws before any of them is looked at.
      std::vector<Address> starts;
      std::uint64_t offset = 0;
      for (const formats::macho::Leb128& leb : cmd.function_starts) {
        offset += leb.value;
        const auto a = add(text_at, static_cast<std::int64_t>(offset));
        if (!a) return false;
        starts.push_back(*a);
      }
      for (const Address& at : starts) {
        if (manager.monitor().canceled()) return false;
        // Java's quirk: it's the segment's address that's tested, not the start's.
        if (!set.contains(text_at)) continue;
        const std::optional<std::string> skip = skip_reason(manager, pseudo, at);
        if (skip) {
          if (option_bool(kBookmarkSkipped)) {
            if (auto r = bookmark(manager, at, *skip); !r) return std::unexpected(r.error());
          }
          continue;
        }
        AddressSet start;
        start.add(at);
        auto made = disassemble(manager, start, options);
        if (!made) return std::unexpected(made.error());
        manager.code_defined(*made);
        auto created = create_function(manager, at);
        if (!created) return std::unexpected(created.error());
        if (*created ? option_bool(kBookmarkNew) : option_bool(kBookmarkFailed)) {
          if (auto r = bookmark(manager, at, *created ? "New Function" : "Failed Function"); !r) return std::unexpected(r.error());
        }
      }
    }
    return true;
  }

  /// Why a start isn't made a function: data there, a function there, or with the pseudo
  /// disassembler, a "UDF" instruction there or no valid subroutine. (pdis.disassemble catches
  /// what it would throw itself, so Java's e.getMessage() never comes into it.)
  std::optional<std::string> skip_reason(Manager& manager, PseudoDisassembler& pseudo, Address at) {
    listing::ListingModel& model = manager.model();
    // getDataAt(addr) != null && !isUndefined(addr, addr): defined data starting there.
    if (const auto unit = model.defined_unit(at); unit && !unit->instruction && unit->first == at) return "Skipped Existing Data";
    if (model.function_at(at) != nullptr) return "Skipped Existing Function";
    if (!option_bool(kUsePseudo)) return std::nullopt;
    const PseudoDisassembler::Instruction* in = pseudo.disassemble(at);
    if (in != nullptr && in->parsed && equals_ignore_case(in->parsed->instruction.mnemonic, "UDF")) return "Skipped \"UDF\" Instruction";
    if (!pseudo.is_valid_subroutine(at, true, false)) return "Skipped Invalid Subroutine";
    return std::nullopt;
  }

  static bool equals_ignore_case(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
      const auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
      if (lower(a[i]) != lower(b[i])) return false;
    }
    return true;
  }

  /// setBookmark: an Analysis bookmark, the message its category.
  Result<void> bookmark(Manager& manager, Address at, const std::string& message) {
    return manager.step(name(), [&]() -> Result<void> { return manager.editor().set_bookmark(at, "Analysis", message, "LC_FUNCTION_STARTS"); });
  }
};

}  // namespace

void add_macho_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) {
  out.push_back(std::make_unique<ConstructorDestructorAnalyzer>());
  out.push_back(std::make_unique<CFStringAnalyzer>());
  out.push_back(std::make_unique<FunctionStartsAnalyzer>());
}

}  // namespace geryon::analysis
