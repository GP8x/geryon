// libFuzzer harness for a program's DWARF imported as the DWARF analyzer imports it (DWARFImporter
// .performImport): the low-level readers (abbreviations, attribute forms, line programs,
// expressions, the address, string, range and location tables, macros) under the DIE container,
// names, types, functions and variables, the line table's source map and the macro enums, into a
// small x86-64 ELF kept in memory (tests/minimal_elf.hh: RETs at 0x1000-0x3fff, data at
// 0x4000-0x4fff), each input's steps undone. What the reading throws as Java does (IOException,
// DWARFException, DWARFExpressionException, and the RuntimeExceptions the analysis manager
// reports: the readers' own, ArithmeticException as std::domain_error, IllegalArgumentException as
// std::invalid_argument) is an answer, not a failure.
//
// The input is the sections, each started by the marker "\x7f" "DW" and a byte naming it
// (section_names(), modulo their count: 0 debug_info, 1 debug_abbrev, 2 debug_str, ...); a
// section named twice is the two runs one after the other. The bytes before the first marker are
// the import options: the first byte's bits turn on the comments (DIE info, source info, lexical
// blocks, inlined functions, storage info), turn on Ignore Parameter Storage Info, make macro
// enums of every macro, and turn off Try To Pack Structs. tools/fuzz/seed-debug.py makes seeds of
// the corpus programs' sections.

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "../minimal_elf.hh"
#include "dwarf/importer.hh"
#include "dwarf/program.hh"
#include "dwarf/sections.hh"
#include "dwarf/types.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/formats/bytes.hh"
#include "trial_program.hh"

using namespace geryon;
namespace dw = geryon::analysis::dwarf;

namespace {

constexpr char kMarker[] = "\x7f" "DW";
constexpr std::size_t kMarkerSize = 3;

test::TrialProgram* trial() {
  static const std::unique_ptr<test::TrialProgram> p =
      test::TrialProgram::load(test::minimal_elf_x86_64(0x1000, 0x3000, 0x4000, 0x1000), "dwarf-fuzz", "Executable and Linking Format (ELF)");
  return p.get();
}

dw::ImportOptions options_of(std::uint8_t flags) {
  dw::ImportOptions o;
  o.output_die_info = (flags & 0x01) != 0;
  o.output_source_info = (flags & 0x02) != 0;
  o.output_lexical_block_comments = (flags & 0x04) != 0;
  o.output_inline_function_comments = (flags & 0x08) != 0;
  o.show_variable_storage_info = (flags & 0x10) != 0;
  o.ignore_parameter_storage = (flags & 0x20) != 0;
  if ((flags & 0x40) != 0) o.macro_enums = "ALL";
  o.try_pack_structs = (flags & 0x80) == 0;
  return o;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  test::TrialProgram* p = trial();
  if (p == nullptr) return 0;
  const std::string_view in(reinterpret_cast<const char*>(data), size);
  std::size_t at = in.find(std::string_view(kMarker, kMarkerSize));
  const dw::ImportOptions options = options_of(at != 0 && size != 0 ? data[0] : 0);
  const std::span<const std::string_view> names = dw::section_names();
  std::vector<std::vector<std::byte>> sections(names.size());
  while (at != std::string_view::npos && at + kMarkerSize < size) {
    const std::size_t which = data[at + kMarkerSize] % names.size();
    const std::size_t from = at + kMarkerSize + 1;
    at = in.find(std::string_view(kMarker, kMarkerSize), from);
    const std::size_t to = at == std::string_view::npos ? size : at;
    const auto* first = reinterpret_cast<const std::byte*>(data + from);
    sections[which].insert(sections[which].end(), first, first + (to - from));
  }
  if (sections[0].empty() || sections[1].empty()) return 0;  // hasExpectedDWARFSections: no provider without both
  dw::SectionSet set;
  for (std::size_t i = 0; i < names.size(); ++i) {
    if (sections[i].empty()) continue;
    set.found.emplace(std::string(names[i]), formats::ByteProvider::from_bytes(std::move(sections[i]), std::string(names[i])));
  }
  p->analyze([&](analysis::Manager& manager) {
    // As DWARFAnalyzer.added does, past finding the sections; the catches are its own and those of
    // AnalysisTaskWrapper (a RuntimeException is reported, and analysis goes on).
    const auto row = manager.use_row(edit::OverwriteWriter::DebugInfo, "DWARF");
    try {
      dw::DwarfProgram dwarf(manager.program(), options, std::move(set));
      edit::TypeMaker maker(manager.editor());
      dw::TypeManager types(dwarf, maker);
      if (auto r = manager.step("DWARF", [&] { return types.init(); }); r) {
        dwarf.init();
        (void)dw::perform_import(dwarf, types, manager);
      }
    } catch (const formats::IoError&) {
    } catch (const dw::JavaRuntimeError&) {
    } catch (const formats::dwarf::ExpressionError&) {
    } catch (const std::domain_error&) {
    } catch (const std::invalid_argument&) {
    }
    manager.restore_row(row);
  });
  return 0;
}
