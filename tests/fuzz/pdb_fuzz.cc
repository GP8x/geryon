// libFuzzer harness for the PDB reader (libs/formats/pdb), built twice. pdb_fuzz reads the input
// as `geryon-cli pdb` does: the MSF and its directory, the PDB stream's name table and string
// tables, every TPI and IPI record (and its text), the DBI's modules, contributions, segment map,
// debug streams and section headers, the symbol records stream's symbols and every module's (by
// offset, and through MsSymbolIterator), the globals' and publics' hash records and the publics'
// address, thunk and section maps, then each module's C11 lines and C13 sections, filtered too.
// With GERYON_FUZZ_PDB_APPLY (pdb_apply_fuzz) the input is instead applied as PDB Universal
// applies a PDB, its types and main symbols, then its function internals and source lines, to a
// small PE kept in memory (tests/minimal_pe.hh), each input's steps undone. What the reader throws
// as Java does (PdbException, IOException, a RuntimeException by its class) is an answer, not a
// failure. A type stream's header can claim two billion type indexes, which Java and Geryon walk
// one by one: the read walks only those of its records and the two past them, and the apply
// leaves out a PDB that claims more. tools/fuzz/seed-debug.py seeds both with the corpus PDBs.

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/pdb/dbi.hh"
#include "geryon/formats/pdb/lines.hh"
#include "geryon/formats/pdb/pdb.hh"

#ifdef GERYON_FUZZ_PDB_APPLY
#include "../minimal_pe.hh"
#include "pdb/applicator.hh"
#include "pdb/applicator_internal.hh"
#include "trial_program.hh"
#endif

using namespace geryon;
namespace pdb = geryon::formats::pdb;

namespace {

std::size_t seen = 0;  // what was read, so that nothing read is left unused

/// What `geryon-cli pdb` makes a line of an error: a stream or walk that throws is one answer.
template <class F>
void guarded(F&& f) {
  try {
    f();
  } catch (const pdb::PdbError&) {
  } catch (const pdb::PdbRuntimeError&) {
  } catch (const formats::IoError&) {
  }
}

formats::ByteProvider provider_of(const std::uint8_t* data, std::size_t size) {
  std::vector<std::byte> bytes(size);
  if (size != 0) std::memcpy(bytes.data(), data, size);
  return formats::ByteProvider::from_bytes(std::move(bytes), "fuzz.pdb");
}

[[maybe_unused]] void read_all(const std::uint8_t* data, std::size_t size) {
  guarded([&] {
    auto p = pdb::Pdb::parse(provider_of(data, size));
    p->deserialize_directory();
    seen += p->parameters().size() + (p->guid() ? 1 : 0);
    for (int s = 0; s < p->msf().num_streams(); ++s) {
      const pdb::MsfStream* stream = p->msf().stream(s);
      seen += stream != nullptr ? static_cast<std::size_t>(stream->length) : 0;
    }
    for (const auto& [name, stream] : p->names().pairs) seen += name.size();
    for (const auto& [stream, strings] : p->names().strings) seen += strings.size();
    p->deserialize_type_streams();
    const std::unique_ptr<pdb::DebugInfo> dbi = pdb::DebugInfo::parse(*p);
    for (const pdb::TypeProgramInterface* tpi : {p->tpi(), p->ipi()}) {
      if (tpi == nullptr) continue;
      const bool item = tpi == p->ipi();
      const std::int64_t last = std::min<std::int64_t>(tpi->type_index_max_exclusive(), std::int64_t{tpi->type_index_min()} + tpi->record_count() + 2);
      for (std::int32_t n = tpi->type_index_min(); n < last; ++n) {
        const pdb::RecordNumber number = pdb::RecordNumber::make(item ? pdb::RecordCategory::Item : pdb::RecordCategory::Type, n);
        try {
          const pdb::MsTypePtr record = p->type_record(number);
          seen += record->class_name().size() + record->str().size();
        } catch (const pdb::PdbRuntimeError&) {
        }
      }
    }
    if (!dbi) return;
    for (const pdb::ModuleInformation& m : dbi->modules()) seen += m.module_name.size() + m.filenames.size();
    seen += dbi->contributions().size() + dbi->segment_map().size();
    for (int i = 0; i <= static_cast<int>(pdb::DebugType::SectionHeaderOrig); ++i) seen += static_cast<std::size_t>(dbi->debug_stream(static_cast<pdb::DebugType>(i)));
    guarded([&] {
      for (const pdb::DebugType t : {pdb::DebugType::SectionHeader, pdb::DebugType::SectionHeaderOrig}) {
        if (const auto headers = dbi->image_section_headers(*p, t)) seen += headers->size();
      }
      if (const auto omap = dbi->omap_from_source(*p)) seen += omap->size();
    });
    // The symbols by offset, the symbol records stream's then each module's.
    const auto symbols = [&](const auto& read) {
      guarded([&] {
        for (const auto& [offset, symbol] : read()) {
          try {
            seen += symbol->class_name().size() + symbol->str().size();
          } catch (const pdb::PdbRuntimeError&) {
          }
        }
      });
    };
    symbols([&] { return dbi->symbol_records().symbols_by_offset(); });
    for (int i = 0; i < dbi->num_modules(); ++i) symbols([&] { return dbi->symbol_records().module_symbols_by_offset(i); });
    // MsSymbolIterator over the symbol records stream and each module.
    const auto iterate = [&](const auto& make) {
      guarded([&] {
        pdb::MsSymbolIterator it = make();
        while (it.has_next()) {
          seen += it.next()->class_name().size();
          seen += static_cast<std::size_t>(it.current_offset());
        }
      });
    };
    iterate([&] { return dbi->symbol_iterator(); });
    for (int m = 1; m <= dbi->num_modules(); ++m) iterate([&] { return dbi->symbol_iterator(m); });
    // The hash records, and the publics' maps.
    const pdb::GlobalSymbolInformation& gsi = dbi->global_symbol_information();
    const pdb::PublicSymbolInformation& psi = dbi->public_symbol_information();
    guarded([&] { seen += gsi.modified_hash_record_symbol_offsets().size(); });
    guarded([&] { seen += psi.modified_hash_record_symbol_offsets().size(); });
    guarded([&] { seen += psi.address_map_symbol_offsets().size(); });
    guarded([&] { seen += psi.thunk_target_offsets_by_table_offset().size(); });
    guarded([&] { seen += psi.absolute_offsets_by_section_number().size(); });
    // Each module's lines.
    for (int m = 1; m <= dbi->num_modules(); ++m) {
      const pdb::Module& module = dbi->module(m);
      guarded([&] {
        if (const std::optional<pdb::C11Lines> lines = module.line_information()) seen += lines->str().size() + lines->dump().size();
      });
      guarded([&] {
        pdb::C13SectionIterator it = module.c13_section_iterator();
        while (const pdb::C13SectionPtr section = it.find_and_parse()) {
          try {
            seen += section->str().size();
          } catch (const pdb::PdbRuntimeError&) {
          }
          seen += section->dump().size();
          if (const auto* checksums = dynamic_cast<const pdb::FileChecksumsC13Section*>(section.get())) seen += checksums->offsets().size();
        }
      });
      for (const pdb::C13Type type : {pdb::C13Type::FileChecksums, pdb::C13Type::Lines, pdb::C13Type::IlLines, pdb::C13Type::InlineeLines}) {
        guarded([&] {
          pdb::C13SectionIterator it = module.c13_section_iterator(type);
          while (it.has_next()) (void)it.next();
        });
      }
    }
  });
}

#ifdef GERYON_FUZZ_PDB_APPLY

test::TrialProgram* trial() {
  static const std::unique_ptr<test::TrialProgram> p = test::TrialProgram::load(test::minimal_pe_dll(), "pdb-apply-fuzz", "Portable Executable (PE)");
  return p.get();
}

/// PdbParser.parse and deserialize, as PDB Universal reads the file: none for a PdbException or
/// an IOException.
std::unique_ptr<pdb::Pdb> parsed(const std::uint8_t* data, std::size_t size) {
  try {
    auto p = pdb::Pdb::parse(provider_of(data, size));
    p->deserialize_directory();
    p->deserialize_type_streams();
    return p;
  } catch (const pdb::PdbError&) {
  } catch (const formats::IoError&) {
  }
  return nullptr;
}

void apply(const std::uint8_t* data, std::size_t size) {
  test::TrialProgram* p = trial();
  if (p == nullptr) return;
  // A RuntimeException out of reading or applying goes up to the analysis manager, which
  // reports it (AnalysisTaskWrapper).
  try {
    const std::unique_ptr<pdb::Pdb> first = parsed(data, size);
    if (first == nullptr) return;
    for (const pdb::TypeProgramInterface* tpi : {first->tpi(), first->ipi()}) {
      if (tpi != nullptr && std::int64_t{tpi->type_index_max_exclusive()} - tpi->type_index_min() > tpi->record_count() + 2) return;
    }
    p->analyze([&](analysis::Manager& manager) {
      try {
        const analysis::pdb::ApplicatorOptions options;
        auto state = analysis::pdb::new_analysis_state();
        auto applied = analysis::pdb::apply_types_and_main_symbols(manager, *first, "fuzz.pdb", options, *state);
        if (!applied || !*applied) return;
        // ProcessPdbFunctionInternalsCommand reads the file again.
        const std::unique_ptr<pdb::Pdb> second = parsed(data, size);
        if (second == nullptr) return;
        (void)analysis::pdb::apply_function_internals(manager, *second, "fuzz.pdb", options, *state);
      } catch (const pdb::PdbRuntimeError&) {
      } catch (const analysis::pdb::JavaError&) {
      } catch (const formats::IoError&) {
      }
    });
  } catch (const pdb::PdbRuntimeError&) {
  }
}

#endif

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
#ifdef GERYON_FUZZ_PDB_APPLY
  apply(data, size);
#else
  read_all(data, size);
#endif
  return seen == static_cast<std::size_t>(-1) ? 1 : 0;
}
