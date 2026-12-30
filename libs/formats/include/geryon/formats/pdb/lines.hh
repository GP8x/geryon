#pragma once

// A module's line information, after its symbols (pdbreader): C11Lines, and the C13 sections that
// C13SectionIterator walks (C13Section.parse picks each one's class by its C13Type): the file
// checksums, the lines and IL lines (AbstractLinesC13Section, with C13FileRecord, C13LineRecord and
// C13ColumnRecord), the inlinee lines, the cross-scope exports and imports, and the kinds Java keeps
// only as bytes (AbstractUnimplementedC13Section). str is each class's toString and dump its dump,
// the text the oracle compares. Module::line_information and Module::c13_section_iterator (dbi.hh)
// find the parts in a module's stream.

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "geryon/formats/pdb/msf.hh"

namespace geryon::formats::pdb {

// --- C11 ---------------------------------------------------------------------------------------

/// C11LinesStartEnd.
struct C11LinesStartEnd {
  std::uint32_t start = 0, end = 0;
};

/// C11Lines: a file table then, for each file, its segments' offsets and line numbers. (Java's
/// reader has never met real data, by its own account.)
struct C11Lines {
  int num_files = 0;                                       ///< cFile
  int num_segments = 0;                                    ///< cSeg
  std::vector<std::int32_t> base_src_files;                ///< baseSrcFile: where each file's part starts
  std::vector<C11LinesStartEnd> start_end;                 ///< one per segment
  std::vector<int> segments;                               ///< seg
  std::vector<int> per_file_num_segments;                  ///< ccSegs
  std::vector<std::vector<std::int32_t>> per_file_base_src_lines;
  std::vector<std::vector<C11LinesStartEnd>> per_file_start_ends;
  std::vector<std::string> file_names;
  std::vector<std::vector<int>> per_file_segment_numbers;
  std::vector<std::vector<std::vector<std::uint32_t>>> per_file_per_segment_offsets;
  std::vector<std::vector<std::vector<int>>> per_file_per_segment_line_numbers;

  /// C11Lines.parse: only the counts (zero) where there are fewer than four bytes. A PdbError where
  /// it runs short, or for a file's start of 2^31 or more.
  static C11Lines parse(PdbByteReader& r);
  [[nodiscard]] std::string str() const;
  [[nodiscard]] std::string dump() const;
};

// --- C13 ---------------------------------------------------------------------------------------

/// C13Type: a section's type value with its ignore bit (0x80000000) masked off. Unknown for a value
/// it doesn't know; All (0) is the iterator's "every section", and is also what a value of 0 (or the
/// ignore bit alone) looks up as.
enum class C13Type : std::int32_t {
  Unknown = INT32_MIN,
  All = 0,
  Symbols = 0xf1,
  Lines = 0xf2,
  StringTable = 0xf3,
  FileChecksums = 0xf4,
  FrameData = 0xf5,
  InlineeLines = 0xf6,
  CrossScopeImports = 0xf7,
  CrossScopeExports = 0xf8,
  IlLines = 0xf9,
  FuncMdTokenMap = 0xfa,
  TypeMdTokenMap = 0xfb,
  MergedAssemblyInput = 0xfc,
  CoffSymbolRva = 0xfd,
};

/// C13Type.fromValue (the ignore bit masked off) and C13Type.ignore.
[[nodiscard]] C13Type c13_type(std::int32_t value);
[[nodiscard]] inline bool c13_ignore(std::int32_t value) { return (static_cast<std::uint32_t>(value) & 0x80000000U) != 0; }
/// The simple name of the class C13Section.parse makes for a type (UnknownC13Section for Unknown
/// and All).
[[nodiscard]] const char* c13_class_name(C13Type type);

/// C13Section: one section of a module's C13 part, by the type its header gave.
class C13Section {
 public:
  C13Section(C13Type type, bool ignore) : type_(type), ignore_(ignore) {}
  virtual ~C13Section() = default;
  C13Section(const C13Section&) = delete;
  C13Section& operator=(const C13Section&) = delete;

  /// The type the header gave (All or Unknown for an UnknownC13Section).
  [[nodiscard]] C13Type type() const { return type_; }
  /// The header's ignore bit was set.
  [[nodiscard]] bool ignore() const { return ignore_; }
  /// getClass().getSimpleName().
  [[nodiscard]] const char* class_name() const { return c13_class_name(type_); }
  /// toString.
  [[nodiscard]] virtual std::string str() const = 0;
  /// dump: the class name's head line, dumpInternal, then its tail line.
  [[nodiscard]] std::string dump() const;

 protected:
  virtual void dump_internal(std::string& out) const = 0;

 private:
  C13Type type_;
  bool ignore_;
};
using C13SectionPtr = std::shared_ptr<const C13Section>;

/// AbstractUnimplementedC13Section: SymbolsC13Section, StringTableC13Section, FrameDataC13Section,
/// FuncMdTokenMapC13Section, TypeMdTokenMapC13Section, MergedAssemblyInputC13Section,
/// CoffSymbolRvaC13Section and UnknownC13Section, which keep their bytes and dump them.
class UnimplementedC13Section : public C13Section {
 public:
  UnimplementedC13Section(C13Type type, bool ignore, std::vector<std::uint8_t> bytes) : C13Section(type, ignore), bytes_(std::move(bytes)) {}
  [[nodiscard]] const std::vector<std::uint8_t>& bytes() const { return bytes_; }
  [[nodiscard]] std::string str() const override { return class_name(); }

 protected:
  void dump_internal(std::string& out) const override;

 private:
  std::vector<std::uint8_t> bytes_;
};

/// C13ChecksumType.fromValue(v)'s name: UnknownChecksumType for anything but 0 to 3.
[[nodiscard]] const char* c13_checksum_type_name(int value);

/// C13FileChecksum: one source file's name (an offset into "/names") and checksum.
struct C13FileChecksum {
  std::uint32_t offset_filename = 0;
  int length = 0;               ///< of the checksum, a byte
  int checksum_type_value = 0;  ///< a byte: 0 none, 1 MD5, 2 SHA-1, 3 SHA-256
  std::vector<std::uint8_t> bytes;
  /// Six bytes of header, the checksum, then padding to 4 (align4 from the section's start).
  static C13FileChecksum parse(PdbByteReader& r);
  [[nodiscard]] std::string str() const;
};

/// FileChecksumsC13Section: the module's source files, which the line records' file ids are offsets
/// into.
class FileChecksumsC13Section : public C13Section {
 public:
  /// Records while six bytes are left; a PdbError for one whose checksum runs short.
  FileChecksumsC13Section(PdbByteReader& r, bool ignore);
  [[nodiscard]] const std::vector<C13FileChecksum>& file_checksums() const { return checksums_; }
  /// getFileChecksumByOffset: the record at that offset in the section; none for another.
  [[nodiscard]] const C13FileChecksum* file_checksum_by_offset(std::int32_t offset) const;
  /// The offsets the records start at, in order (getFileChecksumByOffset's keys).
  [[nodiscard]] std::vector<std::int32_t> offsets() const;
  [[nodiscard]] std::string str() const override;

 protected:
  void dump_internal(std::string& out) const override;

 private:
  std::vector<C13FileChecksum> checksums_;
  std::map<std::int32_t, std::size_t> by_offset_;
};

/// C13ColumnRecord.
struct C13ColumnRecord {
  int offset_column_start = 0, offset_column_end = 0;  ///< unsigned shorts
  [[nodiscard]] std::string str() const;
};

/// C13LineRecord: an offset (from the section's offCon) and its line.
struct C13LineRecord {
  std::uint32_t offset = 0;
  std::uint32_t bit_vals = 0;  ///< the start line (24 bits), the end's delta (7), the statement bit
  std::optional<C13ColumnRecord> column;
  [[nodiscard]] std::int64_t line_num_start() const { return bit_vals & 0xffffff; }
  [[nodiscard]] std::int64_t delta_line_end() const { return (bit_vals >> 24) & 0x7f; }
  [[nodiscard]] bool is_statement() const { return (bit_vals & 0x80000000U) != 0; }
  [[nodiscard]] bool is_expression() const { return !is_statement(); }
  /// isSpecialLine: a start of 0xfeefee or 0xf00f00.
  [[nodiscard]] bool is_special_line() const { return line_num_start() == 0xfeefee || line_num_start() == 0xf00f00; }
  /// dump: the line (and columns), the offset with offCon added, and the kind.
  void dump(std::string& out, std::int64_t off_con) const;
};

/// C13FileRecord: one file's line records within a lines section.
struct C13FileRecord {
  std::uint32_t file_id = 0;  ///< an offset into the file checksums section
  std::uint32_t num_lines = 0;
  std::uint32_t len_file_block = 0;
  std::vector<C13LineRecord> line_records;
  /// getFileId: as an int.
  [[nodiscard]] std::int32_t file_id_int() const { return static_cast<std::int32_t>(file_id); }
  /// A PdbError where the header runs short, the block's length isn't its header and records' (Java
  /// works the records' size out in int arithmetic), or the records run short.
  static C13FileRecord parse(PdbByteReader& r, bool has_column);
  void dump(std::string& out, std::int64_t off_con) const;
};

/// AbstractLinesC13Section: LinesC13Section and IlLinesC13Section, the same format.
class AbstractLinesC13Section : public C13Section {
 public:
  /// A PdbError where there aren't twelve bytes of header, or a file record can't be read.
  AbstractLinesC13Section(C13Type type, PdbByteReader& r, bool ignore);
  [[nodiscard]] std::uint32_t off_con() const { return off_con_; }
  [[nodiscard]] int seg_con() const { return seg_con_; }
  [[nodiscard]] int flags() const { return flags_; }
  [[nodiscard]] std::uint32_t len_con() const { return len_con_; }
  /// Flag 1: each file record's line records are followed by a column record for each.
  [[nodiscard]] bool has_column() const { return (flags_ & 1) != 0; }
  [[nodiscard]] const std::vector<C13FileRecord>& file_records() const { return file_records_; }
  /// Java's format has a "%ld", which Formatter rejects: a PdbRuntimeError
  /// (UnknownFormatConversionException).
  [[nodiscard]] std::string str() const override;

 protected:
  void dump_internal(std::string& out) const override;

 private:
  std::uint32_t off_con_ = 0;
  int seg_con_ = 0, flags_ = 0;
  std::uint32_t len_con_ = 0;
  std::vector<C13FileRecord> file_records_;
};

/// LinesC13Section (0xf2).
class LinesC13Section : public AbstractLinesC13Section {
 public:
  LinesC13Section(PdbByteReader& r, bool ignore) : AbstractLinesC13Section(C13Type::Lines, r, ignore) {}
};

/// IlLinesC13Section (0xf9).
class IlLinesC13Section : public AbstractLinesC13Section {
 public:
  IlLinesC13Section(PdbByteReader& r, bool ignore) : AbstractLinesC13Section(C13Type::IlLines, r, ignore) {}
};

/// C13InlineeSourceLine, or C13ExtendedInlineeSourceLine where `extended` (with its extra files).
struct C13InlineeSourceLine {
  std::uint32_t inlinee = 0;  ///< an item (IPI) record number: the inlined function's id
  std::int32_t file_id = 0;   ///< an offset into the file checksums section
  std::int32_t source_line_num = 0;
  bool extended = false;
  std::vector<std::int32_t> extra_file_ids;
  [[nodiscard]] std::string str() const;
};

/// InlineeLinesC13Section: a signature, then plain (0) or extended (1) inlinee lines while there's
/// room for one's fixed part; none for another signature.
class InlineeLinesC13Section : public C13Section {
 public:
  /// A PdbError where the signature or an extended record's extra files run short.
  InlineeLinesC13Section(PdbByteReader& r, bool ignore);
  [[nodiscard]] std::int32_t signature() const { return signature_; }
  [[nodiscard]] const std::vector<C13InlineeSourceLine>& inlinee_lines() const { return lines_; }
  [[nodiscard]] std::string str() const override;

 protected:
  void dump_internal(std::string& out) const override;

 private:
  std::int32_t signature_ = 0;
  std::vector<C13InlineeSourceLine> lines_;
};

/// C13CrossScopeExport.
struct C13CrossScopeExport {
  std::uint32_t local_id = 0, global_id = 0;
  [[nodiscard]] std::string str() const;
};

/// CrossScopeExportsC13Section: records while eight bytes are left.
class CrossScopeExportsC13Section : public C13Section {
 public:
  CrossScopeExportsC13Section(PdbByteReader& r, bool ignore);
  [[nodiscard]] const std::vector<C13CrossScopeExport>& cross_scope_exports() const { return exports_; }
  [[nodiscard]] std::string str() const override;

 protected:
  void dump_internal(std::string& out) const override;

 private:
  std::vector<C13CrossScopeExport> exports_;
};

/// C13CrossScopeImport: a module's object file path (an offset into "/names") and its references.
struct C13CrossScopeImport {
  std::int32_t offset_object_file_path = 0;
  std::uint32_t num_cross_references = 0;
  std::vector<std::uint32_t> reference_ids;
  [[nodiscard]] std::string str() const;
};

/// CrossScopeImportsC13Section: records while eight bytes are left; a PdbError where one's
/// references run short.
class CrossScopeImportsC13Section : public C13Section {
 public:
  CrossScopeImportsC13Section(PdbByteReader& r, bool ignore);
  [[nodiscard]] const std::vector<C13CrossScopeImport>& cross_scope_imports() const { return imports_; }
  [[nodiscard]] std::string str() const override;

 protected:
  void dump_internal(std::string& out) const override;

 private:
  std::vector<C13CrossScopeImport> imports_;
};

/// C13Section.parse: the type and length, then the section of that type from that many bytes. A
/// PdbError where the header or the section runs short.
[[nodiscard]] C13SectionPtr parse_c13_section(PdbByteReader& r);

/// C13SectionIterator: the sections of a module's C13 part of the requested type (All for every
/// one), in order, each parsed as it's reached; others are skipped by their length unparsed.
/// Module's iterators take the sections marked ignore too.
class C13SectionIterator {
 public:
  C13SectionIterator(PdbByteReader reader, C13Type requested, bool process_ignore = true)
      : reader_(std::move(reader)), requested_(requested), process_ignore_(process_ignore) {}
  /// hasNext: where nothing is waiting, find (findAndParse, a PdbError ending it as Java's logs and
  /// drops it). Asked again after that, it carries on from where the failed section left the reader,
  /// as Java's does.
  [[nodiscard]] bool has_next();
  /// next; Java's NoSuchElementException (PdbRuntimeError) at the end.
  C13SectionPtr next();
  /// peek; the same at the end.
  [[nodiscard]] C13SectionPtr peek();
  /// findAndParse: the next section of the type, or none at the end; a PdbError where its header or
  /// it can't be read. (Where a skipped section's negative length leads back to a section already
  /// seen, Java loops until canceled; this ends there.)
  C13SectionPtr find_and_parse();
  /// The message of the PdbError the last find dropped, if it dropped one.
  [[nodiscard]] const std::optional<std::string>& error() const { return error_; }

 private:
  PdbByteReader reader_;
  C13Type requested_;
  bool process_ignore_;
  C13SectionPtr current_;
  std::optional<std::string> error_;
  std::set<int> skipped_;  ///< where the sections skipped began
};

}  // namespace geryon::formats::pdb
