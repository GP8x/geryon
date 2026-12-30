// PdbSourceLinesApplicator: each module's C13 line records as source map entries, their files
// from the module's file checksums. A record runs to the next one's offset, the last to its
// function's length (the deferred function processing noted those); C11 lines and inlinee lines
// are only looked at.

#include <algorithm>

#include "geryon/formats/dwarf/line.hh"
#include "geryon/formats/pdb/lines.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "pdb/applicator_internal.hh"

namespace geryon::analysis::pdb {

namespace {

// SourceFileIdType's storage ids.
constexpr int kIdNone = 0, kIdUnknown = 1, kIdMd5 = 3, kIdSha1 = 4, kIdSha256 = 5;

}  // namespace

void Applicator::apply_source_lines() {
  if (!dbi_) return;  // "PDB: Missing DebugInfo - cannot process line numbers."
  for (int n = 1; n <= dbi_->num_modules(); ++n) {
    const fp::Module& module = dbi_->module(n);
    // processC11Lines: read, and nothing more.
    try {
      (void)module.line_information();
    } catch (const fp::PdbError& e) {
      log(std::string("PDB: Failed to process C11Lines due to ") + e.what());
    }
    step([&]() -> Result<void> {
      apply_c13_sections(module);
      return {};
    });
  }
}

void Applicator::apply_c13_sections(const fp::Module& module) {
  // The first file checksums section; "More than on FileChecksumC13Section" ends the look.
  fp::C13SectionIterator checksums_iter = module.c13_section_iterator(fp::C13Type::FileChecksums);
  fp::C13SectionPtr checksums;
  while (checksums_iter.has_next()) {
    fp::C13SectionPtr s = checksums_iter.next();
    if (checksums) break;
    checksums = std::move(s);
  }
  if (!checksums) return;
  const auto& files = dynamic_cast<const fp::FileChecksumsC13Section&>(*checksums);
  for (const fp::C13Type type : {fp::C13Type::Lines, fp::C13Type::IlLines}) {
    fp::C13SectionIterator lines = module.c13_section_iterator(type);
    while (lines.has_next()) {
      const fp::C13SectionPtr s = lines.next();
      apply_c13_file_records(files, dynamic_cast<const fp::AbstractLinesC13Section&>(*s));
    }
  }
}

void Applicator::apply_c13_file_records(const fp::FileChecksumsC13Section& files, const fp::AbstractLinesC13Section& lines) {
  edit::Editor& ed = manager.editor();
  const listing::ListingModel& model = manager.model();
  const std::int64_t off_con = lines.off_con();
  for (const fp::C13FileRecord& record : lines.file_records()) {
    const program::SourceFile file = source_file(files, record.file_id_int());
    // From the last record back: each runs to the one after it.
    std::int64_t last = -1;
    const auto count = static_cast<std::int32_t>(record.num_lines);
    for (std::int32_t i = count - 1; i >= 0; --i) {
      if (static_cast<std::size_t>(i) >= record.line_records.size()) {
        throw JavaError("java.lang.IndexOutOfBoundsException",
                        "Index " + std::to_string(i) + " out of bounds for length " + std::to_string(record.line_records.size()));
      }
      const fp::C13LineRecord& line = record.line_records[static_cast<std::size_t>(i)];
      const std::int64_t offset = line.offset;
      const PdbAddress at = address(lines.seg_con(), offset + off_con);
      if (last == -1 && at.kind == PdbAddress::Kind::Real) {
        if (const program::Function* f = model.function_containing(at.address)) {
          const auto it = function_lengths_.find(program::ghidra_address_string(f->entry));
          last = it != function_lengths_.end() ? it->second : -1;
        }
      }
      const std::int64_t length = std::max<std::int64_t>(last - offset, 0);
      last = offset;
      // applyRecord.
      const auto start = static_cast<std::int32_t>(line.line_num_start());
      const auto len = static_cast<std::int32_t>(length);
      const auto said = [&](const char* what) {
        log(std::string(what) + " source map info: " + file.path + ", " + std::to_string(start) + ", " + at.str() + ", " + std::to_string(len));
      };
      if (at.kind != PdbAddress::Kind::Real || !at.address.space->is_memory() || start < 0 || len < 0) {
        said("Invalid");
        continue;
      }
      if (model.program().block_at(at.address) == nullptr) {
        log("Skipping source map info (no code unit found at " + at.str() + ")");
        continue;
      }
      if (auto r = ed.add_source_map_entry(file, start, at.address, len); !r) {
        if (r.error().code != Errc::InvalidArgument) raise(r.error());
        said(edit::is_address_out_of_bounds(r.error()) ? "AddressOutOfBoundsException for" : "IllegalArgumentException for");
      }
    }
  }
}

program::SourceFile Applicator::source_file(const fp::FileChecksumsC13Section& files, std::int32_t id) {
  const fp::C13FileChecksum* checksum = files.file_checksum_by_offset(id);
  if (checksum == nullptr) throw JavaError("java.lang.NullPointerException", "checksumInfo is null");
  const std::optional<std::string> name = pdb.names().name_at(static_cast<std::int32_t>(checksum->offset_filename));
  int type = kIdUnknown;
  switch (checksum->checksum_type_value) {
    case 0: type = kIdNone; break;
    case 1: type = kIdMd5; break;
    case 2: type = kIdSha1; break;
    case 3: type = kIdSha256; break;
    default: break;
  }
  // SourceFileUtils.getSourceFileFromPathString: FSUtilities.normalizeNativePath of the name.
  std::string path = name.value_or("");
  std::ranges::replace(path, '\\', '/');
  path = formats::dwarf::append_path("/", path);
  auto made = program::SourceFile::make(path, type, std::string(checksum->bytes.begin(), checksum->bytes.end()));
  if (!made) throw JavaError("java.lang.IllegalArgumentException", made.error().message);
  must(manager.editor().add_source_file(*made));
  return *made;
}

}  // namespace geryon::analysis::pdb
