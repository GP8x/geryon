#pragma once

// DIEContainer, DebugInfoEntry, DIEAggregate and DWARFCompilationUnit: a program's DIEs indexed
// as Ghidra 12.2 indexes them (each DIE's parent and sibling, the units they're in, which DIEs
// other DIEs' abstract origins and specifications point to), read when asked for, and grouped
// into aggregates whose attributes are looked up head first.

#include <cstdint>
#include <functional>
#include <map>
#include <stdexcept>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "geryon/formats/bytes.hh"
#include "geryon/formats/dwarf/dwarf.hh"
#include "geryon/formats/dwarf/line.hh"
#include "geryon/formats/dwarf/tables.hh"

namespace geryon::analysis::dwarf {

namespace fd = formats::dwarf;
using fd::Attribute;
using fd::Tag;

/// A RuntimeException Java lets out of the DWARF reading (a NullPointerException where a section
/// isn't there, an IllegalArgumentException from a range that ends before it starts): nothing
/// below the analyzer catches it.
class JavaRuntimeError : public std::runtime_error {
 public:
  JavaRuntimeError(std::string java_class, const std::string& message) : std::runtime_error(message), type(std::move(java_class)) {}
  std::string type;
};

/// The DWARF sections a section provider found, by their DWARFSectionId; none for one it didn't.
struct Sections {
  const formats::ByteProvider* info = nullptr;
  const formats::ByteProvider* abbrev = nullptr;
  const formats::ByteProvider* str = nullptr;
  const formats::ByteProvider* line_str = nullptr;
  const formats::ByteProvider* line = nullptr;
  const formats::ByteProvider* loc = nullptr;
  const formats::ByteProvider* loclists = nullptr;
  const formats::ByteProvider* ranges = nullptr;
  const formats::ByteProvider* rnglists = nullptr;
  const formats::ByteProvider* addr = nullptr;
  const formats::ByteProvider* str_offsets = nullptr;
  const formats::ByteProvider* macro = nullptr;
};

/// What DIEContainer takes of DWARFProgram.
struct DieOptions {
  bool little_endian = true;
  int default_int_size = 4;  ///< DWARFProgram.getDefaultIntSize: the program's pointer size
  std::string charset = "UTF-8";
  bool address_0_is_tombstone = false;
};

class Dies;

/// DebugInfoEntry: where it is, its index, its unit, and its attributes, read when asked for.
struct Die {
  std::uint64_t offset = 0;
  int index = -1;
  int unit = -1;
  const fd::Abbreviation* abbreviation = nullptr;  ///< none for a terminator
  std::vector<int> attribute_offsets;
  mutable std::vector<std::optional<fd::AttributeValue>> values;  ///< a value read, kept

  [[nodiscard]] Tag tag() const { return abbreviation != nullptr ? abbreviation->tag : Tag::DW_TAG_UNKNOWN; }
};

/// DWARFAttribute: an attribute found, its DIE and definition with it.
struct FoundAttribute {
  const Die* die = nullptr;
  const fd::AttributeDef* def = nullptr;
  fd::AttributeValue value;

  [[nodiscard]] fd::Form form() const { return def->form; }
  template <class T>
  [[nodiscard]] const T* get() const { return std::get_if<T>(&value); }
};

/// DIEAggregate: a head DIE and the DIEs it refers to (abstract origins, a specification), the
/// head's attributes first.
class Aggregate {
 public:
  Aggregate(Dies& dies, std::vector<const Die*> fragments) : dies_(&dies), fragments_(std::move(fragments)) {}

  [[nodiscard]] const Die& head() const { return *fragments_.front(); }
  [[nodiscard]] const Die& last() const { return *fragments_.back(); }
  [[nodiscard]] const std::vector<const Die*>& fragments() const { return fragments_; }
  [[nodiscard]] std::uint64_t offset() const { return head().offset; }
  [[nodiscard]] std::uint64_t decl_offset() const { return last().offset; }
  [[nodiscard]] bool has_offset(std::uint64_t offset) const;
  [[nodiscard]] Tag tag() const { return head().tag(); }
  [[nodiscard]] int unit() const { return head().unit; }
  [[nodiscard]] Dies& dies() const { return *dies_; }

  [[nodiscard]] std::optional<FoundAttribute> find(Attribute id) const;
  [[nodiscard]] bool has(Attribute id) const { return find(id).has_value(); }
  /// getLong, getUnsignedLong, getBool, getString: the default where it's missing or of another kind.
  [[nodiscard]] std::int64_t get_long(Attribute id, std::int64_t fallback) const;
  [[nodiscard]] std::int64_t get_unsigned_long(Attribute id, std::int64_t fallback) const;
  [[nodiscard]] bool get_bool(Attribute id, bool fallback) const;
  [[nodiscard]] std::optional<std::string> get_string(Attribute id) const;
  [[nodiscard]] std::optional<std::string> name() const { return get_string(Attribute::DW_AT_name); }

  /// getRef: the aggregate an attribute refers to, none where it doesn't (an unreadable reference
  /// is warned of and none).
  [[nodiscard]] const Aggregate* ref(Attribute id) const;
  [[nodiscard]] const Aggregate* type_ref() const { return ref(Attribute::DW_AT_type); }
  [[nodiscard]] const Aggregate* parent() const;
  [[nodiscard]] const Aggregate* decl_parent() const;
  [[nodiscard]] const Aggregate* find_ancestor(Tag tag) const;
  [[nodiscard]] int depth() const;
  [[nodiscard]] std::vector<const Die*> children(Tag tag) const;
  /// getAbstractInstance: the fragments after the one with the abstract origin, none without one.
  [[nodiscard]] std::optional<Aggregate> abstract_instance() const;
  /// getSourceFile: DW_AT_decl_file's name in the unit's line table.
  [[nodiscard]] std::optional<std::string> source_file() const;
  [[nodiscard]] bool partial_declaration() const { return has(Attribute::DW_AT_declaration); }
  [[nodiscard]] bool dangling_declaration() const { return partial_declaration() && fragments_.size() == 1; }
  /// getPCRange: low_pc to high_pc (an offset from it unless DW_FORM_addr), empty where there's none.
  [[nodiscard]] fd::Range pc_range() const;
  /// getFunctionParamList: the formal parameters, in the abstract instance's order where there's one.
  [[nodiscard]] std::vector<const Aggregate*> function_params() const;

 private:
  [[nodiscard]] const Die* ref_die(Attribute id) const;
  friend class Dies;
  Dies* dies_;
  std::vector<const Die*> fragments_;
};

/// DWARFCompilationUnit.
struct CompUnit {
  int number = 0;
  std::uint64_t start = 0, end = 0, first_die = 0;
  int int_size = 4;
  int version = 0;
  int pointer_size = 8;
  const std::map<int, fd::Abbreviation>* abbreviations = nullptr;
  int root = -1;  ///< the first DIE's index, once indexed
  fd::LineTable line;  ///< DWARFLine.empty() where it has none
};

/// DWARFImportSummary's counts of what DIEContainer met.
struct DieSummary {
  std::vector<std::string> warnings;  ///< Msg.warn and Msg.error texts, in order
};

class Dies {
 public:
  Dies(Sections sections, DieOptions options);
  Dies(const Dies&) = delete;
  Dies& operator=(const Dies&) = delete;

  /// init then indexData: the tables, the units, every DIE and the aggregates' heads. A
  /// DwarfError for DWARF it can't take; a unit whose DIEs stop reading is left at that DIE.
  void init();

  [[nodiscard]] const std::vector<CompUnit>& units() const { return units_; }
  [[nodiscard]] const CompUnit& unit(int number) const { return units_[static_cast<std::size_t>(number)]; }
  [[nodiscard]] std::size_t die_count() const { return offsets_.size(); }
  [[nodiscard]] const DieOptions& options() const { return options_; }
  [[nodiscard]] DieSummary& summary() { return summary_; }

  /// getDIEByOffset and getDIE(form, offset, cu): none for an offset that isn't a DIE's.
  [[nodiscard]] const Die* die_at(std::uint64_t offset);
  [[nodiscard]] const Die* die(fd::Form form, std::uint64_t raw_offset, const CompUnit& unit);
  [[nodiscard]] const Die* die_by_index(int index);
  /// getAggregate: the aggregate a DIE heads, made once.
  [[nodiscard]] const Aggregate* aggregate(const Die* die);
  [[nodiscard]] const Aggregate* aggregate_at(std::uint64_t offset);
  /// allAggregates: every DIE that isn't the target of another's abstract origin or specification.
  [[nodiscard]] std::vector<const Aggregate*> all_aggregates();
  [[nodiscard]] std::size_t aggregate_count() const { return aggregate_count_; }
  /// getTypeReferers(target, tag): what refers to it by DW_AT_type, of that tag.
  [[nodiscard]] std::vector<const Aggregate*> type_referers(const Aggregate& target, Tag tag);

  [[nodiscard]] const Die* parent_of(int index);
  [[nodiscard]] int depth_of(int index) const;
  [[nodiscard]] std::vector<const Die*> children_of(int index);
  [[nodiscard]] int child_count(int index) const;
  /// getPositionInParent: its place among its parent's children that `filter` takes.
  [[nodiscard]] int position_in_parent(const Die& die, const std::function<bool(Tag)>& filter);

  /// getAttributeValue: an attribute's value, MissingValue where it can't be read. Java's
  /// StackOverflowError (a JavaRuntimeError) where reading it reads it again without end (a unit's
  /// DW_AT_str_offsets_base in a strx form, which needs that base to be read).
  [[nodiscard]] fd::AttributeValue value_of(const Die& die, std::size_t index);
  /// getString(form, offset, cu), getAddress(form, value, cu), getOffsetOfIndexedElement.
  [[nodiscard]] std::string string_of(fd::Form form, std::int64_t offset, const CompUnit& unit);
  [[nodiscard]] std::uint64_t address_of(fd::Form form, std::uint64_t value, const CompUnit& unit);
  [[nodiscard]] fd::ListContext list_context(const CompUnit& unit);
  /// getRangeList: none where the attribute's missing or isn't a number.
  [[nodiscard]] std::optional<std::vector<fd::Range>> range_list(const Aggregate& a, Attribute id);
  /// getLocationList: empty without the attribute, a blob as a wildcard location.
  [[nodiscard]] std::vector<fd::Location> location_list(const Aggregate& a, Attribute id);
  [[nodiscard]] const formats::ByteProvider* debug_line() const { return sections_.line; }
  [[nodiscard]] const formats::ByteProvider* debug_macro() const { return sections_.macro; }
  /// The unit's root DIE as a single aggregate (DWARFCompilationUnit.getCompUnitDIEA).
  [[nodiscard]] Aggregate root_of(const CompUnit& unit);

 private:
  [[nodiscard]] std::uint64_t local_offset(fd::Form form, std::uint64_t raw, const CompUnit& unit);
  [[nodiscard]] const std::map<int, fd::Abbreviation>& abbreviations(std::uint64_t offset);
  [[nodiscard]] int index_of(std::uint64_t offset) const;
  [[nodiscard]] int unit_of_index(int index) const;
  void bootstrap_units();
  void index_unit(CompUnit& unit, std::vector<std::uint64_t>& targets);
  [[nodiscard]] const fd::LineTable& line_at(std::uint64_t offset, const CompUnit& unit);
  [[nodiscard]] fd::FormContext form_context(formats::BinaryReader& reader, const CompUnit& unit, const fd::AttributeDef& def);

  Sections sections_;
  DieOptions options_;
  DieSummary summary_;
  std::map<std::uint64_t, std::unique_ptr<std::map<int, fd::Abbreviation>>> abbreviation_cache_;
  std::vector<CompUnit> units_;
  std::vector<std::uint64_t> offsets_;
  std::vector<int> siblings_, parents_;
  std::map<int, int> unit_by_last_die_;  ///< compUnitDieIndex: a unit's last DIE index -> the unit
  std::vector<bool> has_ref_;            ///< indexHasRef
  std::size_t aggregate_count_ = 0;
  std::map<std::uint64_t, std::unique_ptr<Die>> dies_;
  std::map<std::uint64_t, std::unique_ptr<Aggregate>> aggregates_;
  std::map<std::uint64_t, std::vector<std::uint64_t>> type_referers_;
  std::map<std::uint64_t, fd::LineTable> lines_;
  std::optional<fd::StringTable> strings_, line_strings_;
  fd::IndirectTable address_table_, location_table_, range_table_, string_offsets_;
  int reading_ = 0;  ///< how many attribute reads are under way, one inside another
};

}  // namespace geryon::analysis::dwarf
