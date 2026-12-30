// DIEContainer, DIEAggregate and DWARFCompilationUnit as Ghidra 12.2 reads and indexes them.

#include "dies.hh"

#include <algorithm>
#include <cstdio>

namespace geryon::analysis::dwarf {

namespace {

using formats::BinaryReader;
using formats::IoError;
using fd::Form;

constexpr int kMaxFragments = 20;  // DIEAggregate.MAX_FRAGMENT_COUNT
constexpr int kMaxReadDepth = 256;  // attribute reads one inside another, Java's stack's stand-in

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(v));
  return buf;
}

/// DWARFUtil.toString(DWARFUnitType.class, value).
std::string unit_type_name(int type) {
  switch (type) {
    case 1: return "DW_UT_compile";
    case 2: return "DW_UT_type";
    case 3: return "DW_UT_partial";
    case 4: return "DW_UT_skeleton";
    case 5: return "DW_UT_split_compile";
    case 6: return "DW_UT_split_type";
    case 0x80: return "DW_UT_lo_user";
    case 0xff: return "DW_UT_hi_user";
    default: return "Unknown DWARF Value: 0x" + hex(static_cast<std::uint32_t>(type));
  }
}

const formats::ByteProvider& require(const formats::ByteProvider* section) {
  if (section == nullptr) throw JavaRuntimeError("java.lang.NullPointerException", "a DWARF section that isn't there");
  return *section;
}

}  // namespace

// --- Aggregates ---------------------------------------------------------------------------------

bool Aggregate::has_offset(std::uint64_t offset) const {
  return std::ranges::any_of(fragments_, [&](const Die* d) { return d->offset == offset; });
}

std::optional<FoundAttribute> Aggregate::find(Attribute id) const {
  for (const Die* die : fragments_) {
    if (die->abbreviation == nullptr) continue;
    const auto& defs = die->abbreviation->attributes;
    for (std::size_t i = 0; i < defs.size(); ++i) {
      if (defs[i].id == id) return FoundAttribute{die, &defs[i], dies_->value_of(*die, i)};
    }
  }
  return std::nullopt;
}

std::int64_t Aggregate::get_long(Attribute id, std::int64_t fallback) const {
  const auto a = find(id);
  const auto* n = a ? a->get<fd::NumericValue>() : nullptr;
  return n != nullptr ? n->value() : fallback;
}

std::int64_t Aggregate::get_unsigned_long(Attribute id, std::int64_t fallback) const {
  const auto a = find(id);
  const auto* n = a ? a->get<fd::NumericValue>() : nullptr;
  return n != nullptr ? n->unsigned_value() : fallback;
}

bool Aggregate::get_bool(Attribute id, bool fallback) const {
  const auto a = find(id);
  const auto* b = a ? a->get<fd::BooleanValue>() : nullptr;
  return b != nullptr ? b->value : fallback;
}

std::optional<std::string> Aggregate::get_string(Attribute id) const {
  const auto a = find(id);
  const auto* s = a ? a->get<fd::StringValue>() : nullptr;
  if (s == nullptr) return std::nullopt;
  return s->value;
}

const Die* Aggregate::ref_die(Attribute id) const {
  const auto a = find(id);
  const auto* n = a ? a->get<fd::NumericValue>() : nullptr;
  if (n == nullptr) return nullptr;
  try {
    return dies_->die(a->form(), static_cast<std::uint64_t>(n->unsigned_value()), dies_->unit(a->die->unit));
  } catch (const IoError&) {
    dies_->summary().warnings.push_back("Invalid reference from DIE 0x" + hex(a->die->offset) + " to 0x" + hex(static_cast<std::uint64_t>(n->unsigned_value())) + " (" +
                                        std::string(fd::form_name(a->form())) + ")");
    return nullptr;
  }
}

const Aggregate* Aggregate::ref(Attribute id) const { return dies_->aggregate(ref_die(id)); }
const Aggregate* Aggregate::parent() const { return dies_->aggregate(dies_->parent_of(head().index)); }
const Aggregate* Aggregate::decl_parent() const { return dies_->aggregate(dies_->parent_of(last().index)); }

const Aggregate* Aggregate::find_ancestor(Tag tag) const {
  const Aggregate* p = parent();
  while (p != nullptr && p->tag() != tag) p = p->parent();
  return p;
}

int Aggregate::depth() const { return dies_->depth_of(head().index); }

std::vector<const Die*> Aggregate::children(Tag tag) const {
  std::vector<const Die*> out;
  for (const Die* d : dies_->children_of(head().index)) {
    if (d != nullptr && d->tag() == tag) out.push_back(d);
  }
  return out;
}

std::optional<Aggregate> Aggregate::abstract_instance() const {
  const auto origin = find(Attribute::DW_AT_abstract_origin);
  if (!origin) return std::nullopt;
  for (std::size_t i = 0; i < fragments_.size(); ++i) {
    if (fragments_[i]->offset == origin->die->offset) return Aggregate(*dies_, std::vector<const Die*>(fragments_.begin() + static_cast<std::ptrdiff_t>(i) + 1, fragments_.end()));
  }
  throw JavaRuntimeError("java.lang.IllegalArgumentException", "Should not get here");
}

std::optional<std::string> Aggregate::source_file() const {
  const auto a = find(Attribute::DW_AT_decl_file);
  const auto* n = a ? a->get<fd::NumericValue>() : nullptr;
  if (n == nullptr) return std::nullopt;
  try {
    return dies_->unit(a->die->unit).line.file(n->unsigned_int_exact()).name;
  } catch (const IoError&) {
    return std::nullopt;
  }
}

fd::Range Aggregate::pc_range() const {
  const auto low = find(Attribute::DW_AT_low_pc);
  const auto* low_value = low ? low->get<fd::NumericValue>() : nullptr;
  if (low_value == nullptr) return {};
  std::uint64_t from = 0;
  try {
    from = dies_->address_of(low->form(), static_cast<std::uint64_t>(low_value->unsigned_value()), dies_->unit(unit()));
  } catch (const IoError&) {
    return {};
  }
  if (from == 0 && dies_->options().address_0_is_tombstone) return {};
  std::uint64_t to = from;
  if (const auto high = find(Attribute::DW_AT_high_pc)) {
    if (const auto* h = high->get<fd::NumericValue>()) {
      to = high->form() == Form::DW_FORM_addr ? static_cast<std::uint64_t>(h->unsigned_value()) : from + static_cast<std::uint64_t>(h->unsigned_value());
    }
  }
  try {
    return fd::Range::of(from, to);
  } catch (const std::invalid_argument& e) {
    throw JavaRuntimeError("java.lang.IllegalArgumentException", e.what());
  }
}

std::vector<const Aggregate*> Aggregate::function_params() const {
  std::vector<const Aggregate*> params;
  for (const Die* d : children(Tag::DW_TAG_formal_parameter)) params.push_back(dies_->aggregate(d));
  const auto abstract = abstract_instance();
  if (!abstract) return params;
  // Ordered as the abstract instance has them; extra concrete ones after.
  std::vector<const Aggregate*> ordered;
  for (const Die* d : abstract->children(Tag::DW_TAG_formal_parameter)) {
    const auto it = std::ranges::find_if(params, [&](const Aggregate* p) { return p->has_offset(d->offset); });
    if (it != params.end()) {
      ordered.push_back(*it);
      params.erase(it);
    } else {
      ordered.push_back(dies_->aggregate(d));
    }
  }
  ordered.insert(ordered.end(), params.begin(), params.end());
  return ordered;
}

// --- The container ----------------------------------------------------------------------------

Dies::Dies(Sections sections, DieOptions options) : sections_(sections), options_(std::move(options)) {}

Aggregate Dies::root_of(const CompUnit& unit) {
  // DWARFCompilationUnit.diea: null until init, which Java then fails on.
  if (unit.root < 0) throw JavaRuntimeError("java.lang.NullPointerException", "a unit with no root DIE");
  return Aggregate(*this, {dies_.at(offsets_[static_cast<std::size_t>(unit.root)]).get()});
}

fd::FormContext Dies::form_context(BinaryReader& reader, const CompUnit& unit, const fd::AttributeDef& def) {
  return fd::FormContext{reader, unit.pointer_size, unit.int_size, def, options_.charset,
                         [this, &unit](Form form, std::int64_t offset) { return string_of(form, offset, unit); }};
}

void Dies::init() {
  const bool le = options_.little_endian;
  if (sections_.str != nullptr) strings_.emplace(*sections_.str, le, options_.charset);
  if (sections_.line_str != nullptr) line_strings_.emplace(*sections_.line_str, le, options_.charset);
  range_table_ = fd::IndirectTable(sections_.rnglists, le, fd::IndirectTableHeader::Kind::RangeLists);
  address_table_ = fd::IndirectTable(sections_.addr, le, fd::IndirectTableHeader::Kind::Addresses);
  string_offsets_ = fd::IndirectTable(sections_.str_offsets, le, fd::IndirectTableHeader::Kind::StringOffsets);
  location_table_ = fd::IndirectTable(sections_.loclists, le, fd::IndirectTableHeader::Kind::LocationLists);
  // indexData.
  bootstrap_units();
  range_table_.bootstrap(options_.default_int_size);
  location_table_.bootstrap(options_.default_int_size);
  address_table_.bootstrap(options_.default_int_size);
  string_offsets_.bootstrap(options_.default_int_size);
  std::vector<std::uint64_t> targets;
  for (CompUnit& u : units_) {
    index_unit(u, targets);
    // A unit with no DIEs puts itself at the index of the one before's last.
    unit_by_last_die_.insert_or_assign(static_cast<int>(offsets_.size()) - 1, u.number);
  }
  // indexDIEAggregates.
  has_ref_.assign(offsets_.size(), false);
  for (const std::uint64_t target : targets) {
    const int index = index_of(target);
    if (index < 0) throw fd::DwarfError("");
    has_ref_[static_cast<std::size_t>(index)] = true;
  }
  aggregate_count_ = offsets_.size() - static_cast<std::size_t>(std::ranges::count(has_ref_, true));
  // indexDIEATypeRefs.
  for (const Aggregate* a : all_aggregates()) {
    if (const Aggregate* type = a->type_ref()) type_referers_[type->offset()].push_back(a->offset());
  }
}

void Dies::bootstrap_units() {
  const formats::ByteProvider& info = require(sections_.info);
  BinaryReader r(info, options_.little_endian);
  while (r.valid_index(r.index())) {
    // DWARFUnitHeader.read.
    const std::uint64_t start = r.index();
    const auto length = fd::read_length(r, options_.default_int_size);
    if (!length) break;
    CompUnit u;
    u.number = static_cast<int>(units_.size());
    u.start = start;
    u.end = r.index() + static_cast<std::uint64_t>(length->length);
    u.int_size = length->int_size;
    u.version = r.next_s16();
    if (u.version < 2) throw fd::DwarfError("Unsupported DWARF version [" + std::to_string(u.version) + "]");
    std::uint64_t abbrev_offset = 0;
    if (u.version <= 4) {
      abbrev_offset = r.next_value(u.int_size);
      u.pointer_size = r.next_s8();
    } else {
      const int type = r.next_u8();
      if (type != 1) throw fd::DwarfError("Unsupported unitType " + std::to_string(type) + ", " + unit_type_name(type));
      u.pointer_size = r.next_s8();
      abbrev_offset = r.next_value(u.int_size);
    }
    u.first_die = r.index();
    if (u.first_die > u.end) {
      throw IoError("Invalid length " + std::to_string(u.end - u.start) + " for DWARF Compilation Unit at 0x" + hex(u.start));
    }
    // A unit with no DIEs ends the bootstrap (DWARFUnitHeader.read gives null).
    if (u.first_die == u.end) break;
    u.abbreviations = &abbreviations(abbrev_offset);
    r.set_index(u.end);
    units_.push_back(std::move(u));
  }
}

const std::map<int, fd::Abbreviation>& Dies::abbreviations(std::uint64_t offset) {
  auto& slot = abbreviation_cache_[offset];
  if (!slot) {
    BinaryReader r(require(sections_.abbrev), options_.little_endian, offset);
    slot = std::make_unique<std::map<int, fd::Abbreviation>>(fd::read_abbreviations(r));
  }
  return *slot;
}

void Dies::index_unit(CompUnit& unit, std::vector<std::uint64_t>& targets) {
  BinaryReader r(require(sections_.info), options_.little_endian, unit.first_die);
  int count = 0, parent = -1;
  std::optional<std::uint64_t> unexpected_terminator;
  while (r.index() < unit.end) {
    const std::uint64_t start = r.index();
    try {
      const int index = static_cast<int>(offsets_.size());
      fd::DieHeader h = fd::read_die_header(r, *unit.abbreviations, unit.pointer_size, unit.int_size, unit.number, unit.start);
      if (h.abbreviation == nullptr) {
        if (parent == -1) {
          unexpected_terminator = start;
          continue;
        }
        parent = parents_[static_cast<std::size_t>(parent)];
        continue;
      }
      if (unexpected_terminator) throw fd::DwarfError("Unexpected terminator entry at 0x" + hex(*unexpected_terminator));
      if (parent == -1 && count != 0) throw fd::DwarfError("Unexpected root level DIE at 0x" + hex(start));
      offsets_.push_back(start);
      parents_.push_back(parent);
      siblings_.push_back(index + 1);
      ++count;
      // updateSiblingIndexes: this one and its ancestors end after it.
      for (int i = index; i != -1; i = parents_[static_cast<std::size_t>(i)]) siblings_[static_cast<std::size_t>(i)] = static_cast<int>(siblings_.size());
      if (h.abbreviation->has_children) parent = index;
      auto die = std::make_unique<Die>();
      die->offset = start;
      die->index = index;
      die->unit = unit.number;
      die->abbreviation = h.abbreviation;
      die->attribute_offsets = std::move(h.attribute_offsets);
      die->values.resize(die->attribute_offsets.size());
      const Die& d = *dies_.emplace(start, std::move(die)).first->second;
      if (start == unit.first_die) {
        // DWARFCompilationUnit.init: the root, and its line table.
        unit.root = index;
        const Aggregate single(*this, {&d});
        const auto stmt = single.find(Attribute::DW_AT_stmt_list);
        if (const auto* n = stmt ? stmt->get<fd::NumericValue>() : nullptr; n != nullptr && sections_.line != nullptr) {
          unit.line = line_at(static_cast<std::uint64_t>(n->unsigned_value()), unit);
        }
      }
      const Aggregate single(*this, {&d});
      for (const Attribute id : {Attribute::DW_AT_abstract_origin, Attribute::DW_AT_specification}) {
        const auto ref = single.find(id);
        if (const auto* n = ref ? ref->get<fd::NumericValue>() : nullptr) targets.push_back(local_offset(ref->form(), static_cast<std::uint64_t>(n->unsigned_value()), unit));
      }
    } catch (const fd::DwarfError&) {
      throw;
    } catch (const IoError& e) {
      summary_.warnings.push_back("Failed to read DIE at offset 0x" + hex(start) + " in compunit " + std::to_string(unit.number) + " (at 0x" + hex(unit.start) +
                                  "), skipping remainder of compilation unit: " + (*e.what() != '\0' ? std::string(e.what()) : std::string("unspecified")));
      r.set_index(unit.end);
    }
  }
}

const fd::LineTable& Dies::line_at(std::uint64_t offset, const CompUnit& unit) {
  if (const auto it = lines_.find(offset); it != lines_.end()) return it->second;
  BinaryReader r(*sections_.line, options_.little_endian, offset);
  const Aggregate root = root_of(unit);
  fd::LineContext context{root.get_string(Attribute::DW_AT_comp_dir), unit.pointer_size, options_.charset,
                          [this, &unit](Form form, std::int64_t o) { return string_of(form, o, unit); }};
  return lines_.emplace(offset, fd::read_line_table(r, options_.default_int_size, context)).first->second;
}

std::uint64_t Dies::local_offset(Form form, std::uint64_t raw, const CompUnit& unit) {
  switch (form) {
    case Form::DW_FORM_ref1:
    case Form::DW_FORM_ref2:
    case Form::DW_FORM_ref4:
    case Form::DW_FORM_ref8:
    case Form::DW_FORM_ref_udata: return raw + unit.start;
    case Form::DW_FORM_ref_addr: return raw;
    case Form::DW_FORM_gnu_ref_alt: throw fd::DwarfError("Unsupported DIE reference form: DW_FORM_gnu_ref_alt");
    default:
      summary_.warnings.push_back("Nontypical form " + std::string(fd::form_name(form)) + " used for reference");
      return raw;
  }
}

int Dies::index_of(std::uint64_t offset) const {
  const auto it = std::ranges::lower_bound(offsets_, offset);
  return it != offsets_.end() && *it == offset ? static_cast<int>(it - offsets_.begin()) : -1;
}

int Dies::unit_of_index(int index) const {
  const auto it = unit_by_last_die_.lower_bound(index);  // ceilingEntry
  return it != unit_by_last_die_.end() ? it->second : -1;
}

const Die* Dies::die_at(std::uint64_t offset) {
  if (const auto it = dies_.find(offset); it != dies_.end()) return it->second.get();
  const int index = index_of(offset);
  if (index == -1) return nullptr;
  const int u = unit_of_index(index);
  const CompUnit& unit = units_[static_cast<std::size_t>(u)];
  if (offset < unit.first_die || unit.end < offset) throw JavaRuntimeError("java.lang.RuntimeException", "");
  try {
    BinaryReader r(require(sections_.info), options_.little_endian, offset);
    fd::DieHeader h = fd::read_die_header(r, *unit.abbreviations, unit.pointer_size, unit.int_size, unit.number, unit.start);
    auto die = std::make_unique<Die>();
    die->offset = offset;
    die->index = index;
    die->unit = u;
    die->abbreviation = h.abbreviation;
    die->attribute_offsets = std::move(h.attribute_offsets);
    die->values.resize(die->attribute_offsets.size());
    return dies_.emplace(offset, std::move(die)).first->second.get();
  } catch (const IoError&) {
    return nullptr;
  }
}

const Die* Dies::die(Form form, std::uint64_t raw_offset, const CompUnit& unit) { return die_at(local_offset(form, raw_offset, unit)); }

const Die* Dies::die_by_index(int index) {
  if (index < 0 || static_cast<std::size_t>(index) >= offsets_.size()) return nullptr;
  return die_at(offsets_[static_cast<std::size_t>(index)]);
}

const Aggregate* Dies::aggregate(const Die* head) {
  if (head == nullptr) return nullptr;
  if (const auto it = aggregates_.find(head->offset); it != aggregates_.end()) return it->second.get();
  // createFromHead: abstract origins while new (newest asked first), then one specification.
  Aggregate building(*this, {head});
  const auto newest_first = [&](Attribute id) {
    Aggregate reversed(*this, std::vector<const Die*>(building.fragments_.rbegin(), building.fragments_.rend()));
    return reversed.ref_die(id);
  };
  while (true) {
    const Die* tmp = newest_first(Attribute::DW_AT_abstract_origin);
    if (tmp == nullptr || building.has_offset(tmp->offset) || static_cast<int>(building.fragments_.size()) >= kMaxFragments) break;
    building.fragments_.push_back(tmp);
  }
  if (const Die* spec = newest_first(Attribute::DW_AT_specification)) building.fragments_.push_back(spec);
  return aggregates_.emplace(head->offset, std::make_unique<Aggregate>(std::move(building))).first->second.get();
}

const Aggregate* Dies::aggregate_at(std::uint64_t offset) {
  if (const auto it = aggregates_.find(offset); it != aggregates_.end()) return it->second.get();
  return aggregate(die_at(offset));
}

std::vector<const Aggregate*> Dies::all_aggregates() {
  std::vector<const Aggregate*> out;
  for (std::size_t i = 0; i < offsets_.size(); ++i) {
    if (!has_ref_[i]) out.push_back(aggregate(die_by_index(static_cast<int>(i))));
  }
  return out;
}

std::vector<const Aggregate*> Dies::type_referers(const Aggregate& target, Tag tag) {
  std::vector<const Aggregate*> out;
  const auto it = type_referers_.find(target.offset());
  if (it == type_referers_.end()) return out;
  for (const std::uint64_t offset : it->second) {
    const Aggregate* a = aggregate_at(offset);
    if (a != nullptr && a->tag() == tag) out.push_back(a);
  }
  return out;
}

const Die* Dies::parent_of(int index) {
  const int parent = parents_[static_cast<std::size_t>(index)];
  return parent >= 0 ? die_by_index(parent) : nullptr;
}

int Dies::depth_of(int index) const {
  int depth = 0;
  while (index != -1) {
    index = parents_[static_cast<std::size_t>(index)];
    ++depth;
  }
  return depth - 1;
}

std::vector<const Die*> Dies::children_of(int index) {
  std::vector<const Die*> out;
  if (index < 0) return out;
  const int end = siblings_[static_cast<std::size_t>(index)];
  for (int i = index + 1; i < end; i = siblings_[static_cast<std::size_t>(i)]) out.push_back(die_by_index(i));
  return out;
}

int Dies::child_count(int index) const {
  int n = 0;
  if (index < 0) return n;
  const int end = siblings_[static_cast<std::size_t>(index)];
  for (int i = index + 1; i < end; i = siblings_[static_cast<std::size_t>(i)]) ++n;
  return n;
}

int Dies::position_in_parent(const Die& d, const std::function<bool(Tag)>& filter) {
  const int parent = parents_[static_cast<std::size_t>(d.index)];
  if (parent < 0) return -1;
  int position = 0;
  const int end = siblings_[static_cast<std::size_t>(parent)];
  for (int i = parent + 1; i < end; i = siblings_[static_cast<std::size_t>(i)]) {
    if (i == d.index) return position;
    const Die* child = die_by_index(i);
    if (child != nullptr && filter(child->tag())) ++position;
  }
  throw JavaRuntimeError("java.lang.RuntimeException", "DWARF DIE index failure.");
}

fd::AttributeValue Dies::value_of(const Die& d, std::size_t i) {
  if (d.values[i]) return *d.values[i];
  // A value's read can read another's (a strx string the unit's string offsets base); one that
  // comes back to itself recurses in Java until its stack overflows, so past a depth that's thrown.
  if (reading_ >= kMaxReadDepth) throw JavaRuntimeError("java.lang.StackOverflowError", "an attribute's value needs itself to be read");
  ++reading_;
  struct Leave {
    int& n;
    ~Leave() { --n; }
  } leave{reading_};
  const CompUnit& unit = units_[static_cast<std::size_t>(d.unit)];
  BinaryReader r(require(sections_.info), options_.little_endian, d.offset + static_cast<std::uint64_t>(d.attribute_offsets[i]));
  const fd::AttributeDef& def = d.abbreviation->attributes[i];
  try {
    fd::AttributeValue v = fd::read_value(def.form, form_context(r, unit, def));
    d.values[i] = v;
    return v;
  } catch (const IoError&) {
    return fd::MissingValue{};  // DWARFMissingAttributeValue, not kept
  } catch (const std::invalid_argument& e) {
    // A form Ghidra doesn't read (DW_FORM_ref_sig8): its IllegalArgumentException goes on up.
    throw JavaRuntimeError("java.lang.IllegalArgumentException", e.what());
  }
}

std::string Dies::string_of(Form form, std::int64_t offset, const CompUnit& unit) {
  switch (form) {
    case Form::DW_FORM_line_strp:
      if (!line_strings_) throw JavaRuntimeError("java.lang.NullPointerException", "no .debug_line_str");
      return line_strings_->at(offset);
    case Form::DW_FORM_strp:
      if (!strings_) throw JavaRuntimeError("java.lang.NullPointerException", "no .debug_str");
      return strings_->at(offset);
    case Form::DW_FORM_gnu_strp_alt:
    case Form::DW_FORM_gnu_str_index: throw IoError("Unsupported DWARF string attribute form " + std::string(fd::form_name(form)));
    case Form::DW_FORM_strx:
    case Form::DW_FORM_strx1:
    case Form::DW_FORM_strx2:
    case Form::DW_FORM_strx3:
    case Form::DW_FORM_strx4: {
      const Aggregate root = root_of(unit);
      const std::int64_t base = root.get_unsigned_long(Attribute::DW_AT_str_offsets_base, 0);
      const std::int64_t at = string_offsets_.offset(static_cast<int>(offset), base, unit.start);
      if (!strings_) throw JavaRuntimeError("java.lang.NullPointerException", "no .debug_str");
      return strings_->at(at);
    }
    default: throw IoError("Unsupported string form: " + std::string(fd::form_name(form)));
  }
}

std::uint64_t Dies::address_of(Form form, std::uint64_t value, const CompUnit& unit) {
  switch (form) {
    case Form::DW_FORM_addr:
    case Form::DW_FORM_udata: return value;
    case Form::DW_FORM_addrx:
    case Form::DW_FORM_addrx1:
    case Form::DW_FORM_addrx2:
    case Form::DW_FORM_addrx3:
    case Form::DW_FORM_addrx4: {
      const Aggregate root = root_of(unit);
      return static_cast<std::uint64_t>(address_table_.offset(static_cast<int>(value), root.get_unsigned_long(Attribute::DW_AT_addr_base, 0), unit.start));
    }
    default: throw IoError("Unsupported form " + std::string(fd::form_name(form)));
  }
}

fd::ListContext Dies::list_context(const CompUnit& unit) {
  const Aggregate root = root_of(unit);
  return fd::ListContext{unit.pointer_size, root.pc_range().from, [this, &unit](int index) { return address_of(Form::DW_FORM_addrx, static_cast<std::uint64_t>(index), unit); }};
}

std::optional<std::vector<fd::Range>> Dies::range_list(const Aggregate& a, Attribute id) {
  const auto attr = a.find(id);
  const auto* n = attr ? attr->get<fd::NumericValue>() : nullptr;
  if (n == nullptr) return std::nullopt;
  const CompUnit& unit = units_[static_cast<std::size_t>(a.unit())];
  const auto read = [&](const formats::ByteProvider* section, std::int64_t offset, bool v5) {
    BinaryReader r(require(section), options_.little_endian, static_cast<std::uint64_t>(offset));
    try {
      return v5 ? fd::read_range_list_v5(r, list_context(unit)) : fd::read_range_list_v4(r, list_context(unit));
    } catch (const std::invalid_argument& e) {
      throw JavaRuntimeError("java.lang.IllegalArgumentException", e.what());
    }
  };
  switch (attr->form()) {
    case Form::DW_FORM_rnglistx: {
      const Aggregate root = root_of(unit);
      const std::int64_t offset = range_table_.offset(n->unsigned_int_exact(), root.get_unsigned_long(Attribute::DW_AT_rnglists_base, 0), unit.start);
      return read(sections_.rnglists, offset, true);
    }
    case Form::DW_FORM_sec_offset:
    case Form::DW_FORM_data2:
    case Form::DW_FORM_data4:
    case Form::DW_FORM_data8:
      if (unit.version < 5) return read(sections_.ranges, n->value(), false);
      if (unit.version == 5) return read(sections_.rnglists, n->value(), true);
      break;
    default: break;
  }
  throw IoError("Unsupported attribute form " + attr->def->name() + "->" + std::string(fd::form_name(attr->form())));
}

std::vector<fd::Location> Dies::location_list(const Aggregate& a, Attribute id) {
  const auto attr = a.find(id);
  if (!attr) return {};
  if (const auto* blob = attr->get<fd::BlobValue>()) return {fd::Location{std::nullopt, blob->bytes}};
  const auto* n = attr->get<fd::NumericValue>();
  const std::string described = attr->def->name() + "->" + std::string(fd::form_name(attr->form()));
  if (n == nullptr) throw IoError("Unsupported form " + described + ".");
  const CompUnit& unit = units_[static_cast<std::size_t>(attr->die->unit)];
  try {
    switch (attr->form()) {
      case Form::DW_FORM_sec_offset:
      case Form::DW_FORM_data2:
      case Form::DW_FORM_data4:
      case Form::DW_FORM_data8:
        if (unit.version < 5) {
          BinaryReader r(require(sections_.loc), options_.little_endian, static_cast<std::uint64_t>(n->unsigned_value()));
          return fd::read_location_list_v4(r, list_context(unit));
        }
        if (unit.version == 5) {
          BinaryReader r(require(sections_.loclists), options_.little_endian, static_cast<std::uint64_t>(n->unsigned_value()));
          return fd::read_location_list_v5(r, list_context(unit));
        }
        break;
      case Form::DW_FORM_loclistx: {
        const Aggregate root = root_of(unit);
        const std::int64_t offset = location_table_.offset(n->unsigned_int_exact(), root.get_unsigned_long(Attribute::DW_AT_loclists_base, 0), unit.start);
        BinaryReader r(require(sections_.loclists), options_.little_endian, static_cast<std::uint64_t>(offset));
        return fd::read_location_list_v5(r, list_context(unit));
      }
      default: break;
    }
  } catch (const IoError&) {
    throw IoError("Failed to read location list specified by " + described);
  } catch (const std::invalid_argument&) {
    throw IoError("Failed to read location list specified by " + described);
  }
  throw IoError("Unsupported loclist form " + std::string(fd::form_name(attr->form())));
}

}  // namespace geryon::analysis::dwarf
