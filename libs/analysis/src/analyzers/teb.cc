// TEBAnalyzer and ThreadEnvironmentBlock: a Visual Studio or clang x86 PE gets a "tdb" block
// holding a Thread Environment Block, its fields laid down as data with labels for the Windows
// version chosen, and FS_OFFSET (GS_OFFSET on x86-64) set to it over the executable blocks.

#include <array>
#include <memory>
#include <vector>

#include "analyzers.hh"
#include "geryon/base/java_char.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::analysis {

namespace {

using program::Address;
using DataTypePtr = edit::DataTypePtr;

constexpr const char* kName = "Windows x86 Thread Environment Block (TEB) Analyzer";
constexpr const char* kAddressOption = "Starting Address of the TEB";
constexpr const char* kVersionOption = "Windows OS Version";
constexpr const char* kBlock = "tdb";  // ThreadEnvironmentBlock.BLOCK_NAME
constexpr std::int64_t kConstant = 2;  // MutabilitySettingsDefinition.CONSTANT

/// ThreadEnvironmentBlock.WinVersion: each constant's name and its order.
struct WinVersion {
  const char* name;
  int order;
};
constexpr std::array<WinVersion, 9> kVersions{{{"WIN_3_10", 30010},
                                               {"WIN_3_50", 30050},
                                               {"WIN_95", 40000},
                                               {"WIN_2000", 50000},
                                               {"WIN_XP", 50001},
                                               {"WIN_VISTA", 60000},
                                               {"WIN_7", 60001},
                                               {"WIN_10", 100000},
                                               {"WIN_LATEST", 101900}}};

/// A field's type, as setupDataTypes makes them: a built-in, a void pointer of the program's size
/// (Pointer32DataType or Pointer64DataType), the CLIENT_ID structure, or an array of one.
struct Ty {
  enum class Kind { Builtin, VoidPointer, ClientId, Array };
  Kind kind = Kind::Builtin;
  const char* builtin = nullptr;  ///< Builtin: its class's simple name
  std::shared_ptr<const Ty> element;
  int count = 0;
};

Ty builtin(const char* java_class) { return {Ty::Kind::Builtin, java_class, nullptr, 0}; }
Ty array(const Ty& element, int count) { return {Ty::Kind::Array, nullptr, std::make_shared<const Ty>(element), count}; }

/// A field LayDownFlat lays down.
struct Field {
  int offset = 0;
  std::string name;
  Ty type;
};

/// ThreadEnvironmentBlock.create through LayDownFlat: the fields for the version, in order.
std::vector<Field> fields(int winVersion, bool is64Bit) {
  std::vector<Field> out;
  const auto add = [&](int off32, int off64, const char* name, const Ty& t) {
    const int offset = is64Bit ? off64 : off32;
    if (offset >= 0) out.push_back({offset, name, t});
  };
  // setupDataTypes.
  const Ty DWORDsize = builtin(is64Bit ? "QWordDataType" : "DWordDataType");
  const Ty DWORD = builtin("DWordDataType");
  const Ty PVOID{Ty::Kind::VoidPointer, nullptr, nullptr, 0};
  const Ty ULONG_PTR = PVOID;
  const Ty ULONGLONG = builtin("UnsignedLongLongDataType");
  const Ty ULONG = builtin("DWordDataType");
  const Ty LONG = builtin("DWordDataType");
  const Ty USHORT = builtin("UnsignedShortDataType");
  const Ty UCHAR = builtin("UnsignedCharDataType");
  const Ty WCHAR = builtin("WideChar16DataType");
  const Ty CHAR = builtin("CharDataType");
  const Ty BOOLEAN = builtin("BooleanDataType");
  const Ty HANDLE = PVOID;
  const Ty GUID = builtin("ghidra.app.util.datatype.microsoft.GuidDataType");
  const Ty CLIENT_ID{Ty::Kind::ClientId, nullptr, nullptr, 0};
#include "teb_fields.inc"
  return out;
}

class TebAnalyzer final : public Analyzer {
 public:
  TebAnalyzer() : Analyzer(kName, "Create and mark up a Thread Environment Block. Set FS or GS segments to point to it.", AnalyzerType::Byte) {
    set_priority(priority::kFormat + 2);  // FORMAT_ANALYSIS.after().after()
    set_default_enabled(true);
    add_option({kAddressOption, std::string(), "Address in RAM where TEB is located (must not be mapped to another block)", {}});
    std::vector<std::string> names;
    for (const WinVersion& v : kVersions) names.emplace_back(v.name);
    add_option({kVersionOption, std::string("WIN_7"), "Version of the TEB fields to lay down. Many common fields persist across multiple OS versions.",
                std::move(names), "ghidra.app.util.datatype.microsoft.ThreadEnvironmentBlock$WinVersion"});
  }

  /// An x86 language, and PEUtil.isVisualStudioOrClangPe.
  [[nodiscard]] bool can_analyze(const program::Program& p) const override {
    if (!p.language_id().starts_with("x86")) return false;
    if (p.option("Program Information", "Executable Format").value_or("").find("Portable Executable (PE)") == std::string::npos) return false;
    const std::string compiler = p.option("Program Information", "Compiler").value_or("unknown");
    return compiler == "visualstudio:unknown" || compiler == "clang:unknown";
  }

  [[nodiscard]] Result<bool> added(Manager& manager, const program::AddressSet&) override {
    const program::Program& p = manager.program();
    for (const program::MemoryBlock& b : p.blocks()) {
      if (b.name == kBlock) return true;
    }
    int order = 60001;
    for (const WinVersion& v : kVersions) {
      if (option_text(kVersionOption) == v.name) order = v.order;
    }
    const bool is64 = p.language_id().find("64") != std::string::npos;
    const std::uint64_t size = is64 ? 0x1850 : 0x1000;
    // setTEBAddress: the option's hex (Long.parseLong; empty or bad is 0), else findBlockLocation;
    // an address out of the space fails as the rest does.
    const std::int64_t offset = java_char::parse_integer(java_char::utf16(option_text(kAddressOption)), 16, true).value_or(0);
    Result<Address> at = offset != 0 ? address_in(p.addresses().default_space(), offset) : find_block_location(p, is64, size);
    Result<void> made = at ? create(manager, *at, is64, size, order) : Result<void>(std::unexpected(at.error()));
    // Any exception: logged, and the analysis goes on.
    if (!made) {
      if (made.error().code == Errc::Io || made.error().code == Errc::Internal) return std::unexpected(made.error());
      manager.log(name(), "Failed to create the Thread Environment Block (TEB) - see console log");
      return false;
    }
    return true;
  }

 private:
  /// AddressSpace.getAddress(offset) (makeValidOffset): a sign-extended offset taken back into the
  /// unsigned space, anything else outside it an AddressOutOfBoundsException.
  static Result<Address> address_in(const program::AddressSpace* space, std::int64_t offset) {
    const std::uint64_t max = space->max_offset();
    if (space->bits >= 64 || (offset >= 0 && static_cast<std::uint64_t>(offset) <= max)) return Address{space, static_cast<std::uint64_t>(offset)};
    if (offset < 0 && offset >= -static_cast<std::int64_t>(max) - 1) return Address{space, static_cast<std::uint64_t>(offset) + max + 1};
    return fail(Errc::InvalidArgument, "the TEB's address is outside its space");
  }

  /// findBlockLocation: the usual place where nothing's mapped, else past the default space's last
  /// block end (out of the space past its last address).
  static Result<Address> find_block_location(const program::Program& p, bool is64, std::uint64_t size) {
    const program::AddressSpace* space = p.addresses().default_space();
    Address start{space, is64 ? 0xff00000000ULL : 0xffdff000ULL};
    const std::uint64_t last = start.offset + size - 1;
    bool intersects = false;
    for (const program::MemoryBlock& b : p.blocks()) {
      if (b.start.space == space && b.start.offset <= last && b.end().offset >= start.offset) intersects = true;
    }
    if (!intersects) return start;
    for (const program::MemoryBlock& b : p.blocks()) {
      if (b.start.space != space) continue;
      if (start.offset < b.end().offset) start = b.end();
    }
    if (start.offset == space->max_offset()) return fail(Errc::InvalidArgument, "no room for the TEB");
    return Address{space, start.offset + 1};
  }

  /// createBlocksAndSymbols, then setRegisterValue.
  static Result<void> create(Manager& manager, Address at, bool is64, std::uint64_t size, int order) {
    edit::Editor& ed = manager.editor();
    // getTEBBytes: zeros, but for Self, which holds the block's own address.
    std::vector<std::byte> bytes(size);
    std::uint64_t self = at.offset;
    for (int i = 0; i < (is64 ? 8 : 4); ++i) {
      bytes[static_cast<std::size_t>((is64 ? 0x30 : 0x18) + i)] = static_cast<std::byte>(self & 0xff);
      self >>= 8;
    }
    if (auto r = manager.step(kName, [&]() -> Result<void> {
          auto made = ed.create_block_from_bytes(kBlock, at, bytes, false);
          if (!made) return std::unexpected(made.error());
          return ed.set_block_flags(at, program::MemoryBlock::Read | program::MemoryBlock::Write | program::MemoryBlock::Artificial);
        });
        !r) {
      return r;
    }
    // LayDownFlat: each field as data (its type resolved) and a label, a field that doesn't fit
    // left out with its label ("Unable to insert TEB field").
    for (const Field& f : fields(order, is64)) {
      const Address where{at.space, at.offset + static_cast<std::uint64_t>(f.offset)};
      if (auto r = manager.step(kName, [&]() -> Result<void> {
            edit::TypeMaker maker(ed);
            auto type = make(maker, f.type, is64);
            if (!type) return std::unexpected(type.error());
            auto resolved = maker.resolve(*type, edit::ConflictHandler::Default);
            maker.release();
            if (!resolved) return std::unexpected(resolved.error());
            if (auto made = ed.create_data(where, edit::TypeSpec::stored(*(*resolved)->program_id), manager.model()); !made) {
              if (made.error().code == Errc::Io || made.error().code == Errc::Internal) return made;
              return {};
            }
            auto label = ed.create_label(where, f.name, 0, ed.analysis_source());
            if (!label && (label.error().code == Errc::Io || label.error().code == Errc::Internal)) return std::unexpected(label.error());
            return {};
          });
          !r) {
        return r;
      }
    }
    // markDataAsConstant: Self's pointer.
    const Address self_at{at.space, at.offset + (is64 ? 0x30U : 0x18U)};
    if (auto r = manager.step(kName, [&]() -> Result<void> { return ed.set_data_setting(self_at, "mutability", kConstant); }); !r) return r;
    // setRegisterValue: over each executable block.
    const char* reg = is64 ? "GS_OFFSET" : "FS_OFFSET";
    for (const program::MemoryBlock& b : manager.program().blocks()) {
      if ((b.flags & program::MemoryBlock::Execute) == 0) continue;
      if (auto r = manager.step(kName, [&]() -> Result<void> { return ed.set_register_value(reg, b.start, b.end(), at.offset); }); !r) return r;
    }
    return {};
  }

  /// A field's type as clone(dtManager) gives it, before createData resolves it.
  static Result<DataTypePtr> make(edit::TypeMaker& maker, const Ty& t, bool is64) {
    switch (t.kind) {
      case Ty::Kind::Builtin: {
        DataTypePtr b = maker.builtin(t.builtin);
        if (b == nullptr) return fail(Errc::Unsupported, std::string("the profile has no ") + t.builtin);
        return b;
      }
      case Ty::Kind::VoidPointer: return maker.pointer(maker.builtin("VoidDataType"), is64 ? 8 : 4);
      case Ty::Kind::ClientId: {
        DataTypePtr s = maker.structure({}, "CLIENT_ID", 0);
        auto handle = maker.pointer(maker.builtin("VoidDataType"), is64 ? 8 : 4);
        if (!handle) return std::unexpected(handle.error());
        for (const char* name : {"UniqueProcess", "UniqueThread"}) {
          if (auto r = maker.add(*s, *handle, is64 ? 8 : 4, std::string(name), std::nullopt); !r) return std::unexpected(r.error());
        }
        return s;
      }
      case Ty::Kind::Array: {
        auto element = make(maker, *t.element, is64);
        if (!element) return std::unexpected(element.error());
        return maker.array(*element, t.count, maker.length(**element));
      }
    }
    return fail(Errc::Internal, "a TEB field's type");
  }
};

}  // namespace

void add_teb_analyzers(std::vector<std::unique_ptr<Analyzer>>& out) { out.push_back(std::make_unique<TebAnalyzer>()); }

}  // namespace geryon::analysis
