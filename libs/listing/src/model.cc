#include "geryon/listing/model.hh"

#include <algorithm>
#include <optional>
#include <set>
#include <chrono>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <functional>
#include <future>
#include <mutex>
#include <tuple>

#include "context.hh"
#include "geryon/base/process.hh"
#include "fields.hh"
#include "geryon/listing/pcode.hh"
#include "geryon/program/context_flow.hh"


namespace geryon::listing {

using program::Address;

// --- ListingModel ----------------------------------------------------------------------------

namespace {

/// TemplateSimplifier(fieldOptions).
program::TemplateOptions template_options(const Options& o) {
  program::TemplateOptions t;
  t.enabled = o.boolean("Templates.Simplify Templated Names", true);
  t.depth = o.integer("Templates.Max Template Depth", 0);
  t.max_length = o.integer("Templates.Max Template Length", 20);
  t.min_length = o.integer("Templates.Min Template Length", 10);
  return t;
}

/// BrowserCodeUnitFormatOptions: the operand markup the field options ask for.
program::OperandMarkup::Format operand_format(const Options& o) {
  using F = program::OperandMarkup::Format;
  F f;
  constexpr std::string_view ns = "Operands Field.Display Namespace";
  const bool local = o.state(ns, "showLocalNamespace").value_or("false") == "true";
  const bool non_local = o.state(ns, "showNonLocalNamespace").value_or("true") == "true";
  f.namespaces = local ? (non_local ? F::Namespaces::Always : F::Namespaces::Local)
                       : (non_local ? F::Namespaces::NonLocal : F::Namespaces::Never);
  if (local && o.state(ns, "useLocalPrefixOverride").value_or("false") == "true") {
    std::string prefix = o.state(ns, "localPrefix").value_or("");
    const auto first = prefix.find_first_not_of(" \t");
    prefix = first == std::string::npos ? std::string() : prefix.substr(first, prefix.find_last_not_of(" \t") - first + 1);
    if (!prefix.empty()) f.local_prefix = prefix;
  }
  f.library_in_namespace = o.state(ns, "showLibraryInNamespace").value_or("true") == "true";
  f.register_variables = o.boolean("Operands Field.Markup Register Variable References", true);
  f.stack_variables = o.boolean("Operands Field.Markup Stack Variable References", true);
  f.inferred_variables = o.boolean("Operands Field.Markup Inferred Variable References", true);
  f.always_show_primary = o.boolean("Operands Field.Always Show Primary Reference", true);
  f.follow_pointers = o.boolean("Operands Field.Follow Read or Indirect Pointer References", true);
  f.block_names = o.boolean("Operands Field.Show Block Names", false);
  f.offcut_info = o.boolean("Operands Field.Show Offcut Information", true);
  f.scalar_adjustment = o.boolean("Operands Field.Include Scalar Reference Adjustment", false);
  f.abbreviated_labels = o.boolean("Operands Field.Display Abbreviated Default Label Names", false);
  f.label_string_length = o.integer("Operands Field.Maximum Length of String in Default Labels", 32);
  f.templates = template_options(o);
  return f;
}

/// getPointerReferencedFunction: the function a pointer refers to, whose header the listing
/// shows above it (for external functions by default).
const program::Function* pointer_function(const Context& c, const program::DefinedData& d) {
  const program::DataTypeRecord* t = c.types->find(c.types->typedef_base(d.type));
  if (t == nullptr || (t->kind != program::TypeKind::Pointer && (t->builtin == nullptr || t->builtin->kind != "pointer"))) {
    return nullptr;
  }
  auto it = c.refs->from().find(d.address);
  if (it == c.refs->from().end()) return nullptr;
  for (const program::Reference& r : it->second) {
    if (r.op != 0 || !r.primary) continue;
    const bool external = r.to.valid() && r.to.space->type == program::SpaceType::External;
    const Options& o = c.config.options;
    if (external && !o.boolean("Function Pointers.Display External Function Pointer Header", true)) return nullptr;
    if (!external && !o.boolean("Function Pointers.Display Non-External Function Pointer Header", false)) return nullptr;
    if (external) {
      auto f = c.functions->external_entries().find(r.to);
      return f == c.functions->external_entries().end() ? nullptr : f->second;
    }
    return c.function_at_address(r.to);
  }
  return nullptr;
}

}  // namespace

ListingModel::ListingModel() : ctx_(std::make_shared<Context>()), view_(std::make_unique<ViewState>()) {}
ListingModel::~ListingModel() = default;

namespace {

/// What panels read through, from their worker threads too: the same whatever a view has closed,
/// and nothing a view changes.
const ViewState kUnfolded;

}  // namespace

std::unique_ptr<ListingModel> ListingModel::another_view() const {
  std::unique_ptr<ListingModel> out(new ListingModel());
  out->ctx_ = ctx_;
  *out->view_ = *view_;
  out->view_->scope.reset();  // a scope is the view's own
  return out;
}

namespace {

bool is_memory(const Address& a) {
  if (!a.valid()) return false;
  const program::AddressSpace* sp = a.space->is_overlay() ? a.space->overlay_base : a.space;
  return sp->type == program::SpaceType::Ram || sp->type == program::SpaceType::Code || sp->type == program::SpaceType::Other;
}

const program::Symbol* primary_among(const Context& c, const std::vector<const program::Symbol*>& list) {
  for (const program::Symbol* s : list) {
    if (c.symbols->primary(*s)) return s;
  }
  return nullptr;
}

}  // namespace

void ListingModel::set_stack_depths(StackDepths depths) {
  ctx_->stack_depths = std::move(depths);
  ctx_->stack_depth_entry.reset();
}

void ListingModel::apply(const db::Changes& changes) {
  Context& c = *ctx_;
  c.stack_depth_entry.reset();
  const program::Program& program = *c.program;
  std::set<program::Address> primaries;
  std::map<std::int64_t, std::string> bookmark_types;
  const bool bookmarks_changed = std::ranges::any_of(changes.records, [](const db::RecordChange& change) { return change.table.starts_with("Bookmark"); });
  if (auto bookmarks = program.db().find_table("Bookmark Types"); bookmarks != nullptr && bookmarks_changed) {
    (void)program.db().scan(*bookmarks, [&](const db::Record& r) {
      bookmark_types[r.key.integer] = r.values[0].bytes;
      return true;
    });
  }
  // The last bookmark of a type takes the type with it, so what was removed may no longer be named.
  for (const db::RecordChange& change : changes.records) {
    if (change.table == "Bookmark Types" && change.before) bookmark_types.emplace(change.before->key.integer, change.before->values[0].bytes);
  }
  const auto bookmark_type = [&](const std::string& table, const db::Record* before) {
    const std::int64_t id = before != nullptr ? before->key.integer >> 48 : -1;
    const auto known = bookmark_types.find(id);
    if (known != bookmark_types.end()) return known->second;
    const auto named = bookmark_types.find(std::atoll(table.c_str() + 9));
    return named != bookmark_types.end() ? named->second : std::string();
  };
  for (const db::RecordChange& change : changes.records) {
    if (change.table == "Symbols") {
      const std::int64_t id = change.key.integer;
      if (change.before) {
        const program::Address was = program.decode(change.before->values[1].integer);
        auto at = c.symbols_at.find(was);
        if (at != c.symbols_at.end()) {
          std::erase_if(at->second, [&](const program::Symbol* s) { return s->id == id; });
          if (at->second.empty()) c.symbols_at.erase(at);
        }
        primaries.insert(was);
      }
      c.symbols->apply(id, change.after ? &*change.after : nullptr);
      if (const program::Symbol* s = c.symbols->find(id); s != nullptr && (is_memory(s->address) || (s->address.valid() && s->address.space->type == program::SpaceType::External))) {
        std::vector<const program::Symbol*>& list = c.symbols_at[s->address];
        list.insert(std::ranges::upper_bound(list, id, {}, &program::Symbol::id), s);
        primaries.insert(s->address);
      }
    } else if (change.table == program::kProvenanceTable) {
      c.records->apply(program.decode(change.key.integer), change.after && !change.after->values.empty() ? &change.after->values[0].bytes : nullptr);
      c.symbols->records_changed();
    } else if (change.table == "Comments") {
      const program::Address a = program.decode(change.key.integer);
      if (!change.after) {
        c.comments.erase(a);
      } else {
        CommentSlots slots;
        for (std::size_t kind = 0; kind < CommentSlots::size(); ++kind) {
          const db::Value& v = change.after->values[kind];
          if (!v.null) slots.set(kind, v.bytes);
        }
        if (slots.empty()) {
          c.comments.erase(a);
        } else {
          c.comments.insert_or_assign(a, std::move(slots));
        }
      }
    } else if (change.table.starts_with("Bookmarks")) {
      const std::string type = bookmark_type(change.table, change.before ? &*change.before : (change.after ? &*change.after : nullptr));
      if (change.before) {
        const program::Address a = program.decode(change.before->values[0].integer);
        const auto [first, last] = c.bookmarks.equal_range(a);
        for (auto it = first; it != last; ++it) {
          if (it->second.category == change.before->values[1].bytes && it->second.type == type) {
            c.bookmarks.erase(it);
            break;
          }
        }
      }
      if (change.after) {
        const program::Address a = program.decode(change.after->values[0].integer);
        c.bookmarks.emplace(a, program::Bookmark{a, type, change.after->values[1].bytes, change.after->values[2].bytes});
      }
    }
  }
  for (const program::Address& a : primaries) {
    const auto at = c.symbols_at.find(a);
    c.markup->set_primary(a, at == c.symbols_at.end() ? nullptr : primary_among(c, at->second));
  }
  // What's derived, in the order each depends on the last.
  bool types_changed = false, functions_changed = false, references_changed = false;
  for (const db::RecordChange& change : changes.records) {
    const std::string& t = change.table;
    types_changed = types_changed || t == "Pointers" || t == "Arrays" || t == "Built-in datatypes" || t == "Calling Conventions" || t == "Function Definitions" ||
                    t == "Function Parameters" || t == "Categories" || t == "Typedefs" || t == "Composite Data Types" ||
                    t == "Component Data Types" || t == "Enumeration Data Types" || t == "Enumeration Values";
    references_changed = references_changed || t == "FROM REFS" || t == "TO REFS" || t.starts_with("FromBigRefList_") || t.starts_with("BigRefList_");
    functions_changed = functions_changed || t == "Function Data" || t == "Thunk Functions" || t == "Variable Storage" || t == "Function Tag Map" || t == "Function Tags" ||
                        t == "Range Map - SCOPE ADDRESSES" || t == "Property Map - CallFixup" ||
                        (t == "Property Table" && program::is_prototype_extension(change.key.bytes)) ||
                        (t == "Symbols" && (change.after ? change.after : change.before)->values[3].integer != c.symbols->label_type);
    if (t == "Thunk Functions") c.symbols->set_thunked(change.key.integer, change.after ? std::optional(change.after->values[0].integer) : std::nullopt);
  }
  // A structure's edits change its records in place; anything else has the types read again, as
  // does a step that changed type tables without listing their records (a header parse).
  const bool types_unlisted = std::ranges::any_of(changes.unlisted, [](const std::string& t) {
    return t == "Pointers" || t == "Arrays" || t == "Built-in datatypes" || t == "Calling Conventions" || t == "Function Definitions" ||
           t == "Function Parameters" || t == "Categories" || t == "Typedefs" || t == "Composite Data Types" || t == "Component Data Types" ||
           t == "Enumeration Data Types" || t == "Enumeration Values";
  });
  if (types_unlisted || (types_changed && !c.types->apply_changes(changes.records))) {
    if (auto types = program::DataTypeManager::load(program)) *c.types = std::move(*types);
  }
  // An enum's equates show its names for their values (Equate.getDisplayName): enums changing
  // change them too.
  const auto equates_or_enums = [](const db::RecordChange& change) {
    return change.table == "Equates" || change.table == "Equate References" || change.table == "Enumeration Data Types" || change.table == "Enumeration Values";
  };
  if (types_unlisted || std::ranges::any_of(changes.records, equates_or_enums)) {
    (void)c.markup->reload_equates(program);
  }
  if (std::ranges::any_of(changes.records, [](const db::RecordChange& change) { return change.table == "Memory Blocks" || change.table == "Sub Memory Blocks" || change.table == "Memory Bytes"; })) {
    c.blocks.clear();
    c.block_index.clear();
    for (const program::MemoryBlock& b : program.blocks()) c.blocks.push_back(&b);
    std::ranges::sort(c.blocks, {}, [](const program::MemoryBlock* b) { return b->start; });
    std::uint64_t at = 0;
    for (const program::MemoryBlock* b : c.blocks) {
      c.block_index.push_back(at);
      at += b->length;
    }
  }
  if (std::ranges::any_of(changes.records, [](const db::RecordChange& change) { return change.table == "Range Map - IntMap - LISTING_COLOR"; })) {
    if (auto colors = program.color_ranges()) c.colors = std::move(*colors);
  }
  // Instance settings, or default ones (a type's, a built-in's or a member's): the changed records
  // taken in, else read again.
  if (!c.settings->apply(program, changes)) {
    if (auto settings = program::DataSettings::load(program)) *c.settings = std::move(*settings);
  }
  if (changes.unlisted_table("SourceFiles") || std::ranges::any_of(changes.records, [](const db::RecordChange& change) { return change.table == "SourceFiles"; })) {
    c.source_files.clear();
    if (auto files = program.source_files()) {
      for (program::SourceFile& f : *files) c.source_files.emplace(f.id, std::move(f));
    }
  }
  // The source map by base, then key: the entries a step changed taken out and merged back in
  // where they go, not the whole map read again (debug information adds it a step at a time).
  const auto by_base = [](const program::SourceMapEntry& x, const program::SourceMapEntry& y) { return std::tie(x.base, x.key) < std::tie(y.base, y.key); };
  if (changes.unlisted_table("SourceMap")) {
    if (auto source_map = program.source_map()) {
      c.source_map = std::move(*source_map);
      std::ranges::sort(c.source_map, by_base);
    }
  } else if (std::ranges::any_of(changes.records, [](const db::RecordChange& change) { return change.table == "SourceMap"; })) {
    // Each key touched, as the step left it (the last of its records): gone, or this entry.
    std::map<std::int64_t, std::optional<program::SourceMapEntry>> now;
    for (const db::RecordChange& change : changes.records) {
      if (change.table != "SourceMap") continue;
      now[change.key.integer] = change.after ? std::optional(program.source_map_entry(*change.after)) : std::nullopt;
    }
    std::erase_if(c.source_map, [&](const program::SourceMapEntry& e) { return now.contains(e.key); });
    std::vector<program::SourceMapEntry> added;
    for (const auto& [key, entry] : now) {
      if (entry) added.push_back(*entry);
    }
    std::ranges::sort(added, by_base);
    const auto middle = static_cast<std::ptrdiff_t>(c.source_map.size());
    c.source_map.insert(c.source_map.end(), added.begin(), added.end());
    std::inplace_merge(c.source_map.begin(), c.source_map.begin() + middle, c.source_map.end(), by_base);
  }
  c.instructions->apply(changes);
  c.code->apply(program, *c.types, *c.instructions, changes);
  // What the types' changes reach, or with a type table changed without its records listed, or
  // the calling conventions changed, everything.
  std::optional<std::set<std::int64_t>> affected;
  const bool conventions_changed = std::ranges::any_of(changes.records, [](const db::RecordChange& change) { return change.table == "Calling Conventions"; });
  if (types_changed && !types_unlisted && !conventions_changed) affected = c.types->affected_by(changes.records);
  if (types_changed || types_unlisted) c.code->types_changed(program, *c.types, affected ? &*affected : nullptr);
  c.registers->apply(changes);
  if (functions_changed) (void)c.functions->apply(changes);
  // FunctionDB reads its variables again after a type change: what a parameter's dynamic
  // storage is follows its type's size.
  // The structures made, gone, renamed or moved: a class of that name has its `this` looked for again.
  std::set<std::string> composites_named;
  for (const db::RecordChange& change : changes.records) {
    if (change.table != "Composite Data Types") continue;
    const bool moved = !change.before || !change.after || change.before->values.at(0).bytes != change.after->values.at(0).bytes ||
                       change.before->values.at(3).integer != change.after->values.at(3).integer;
    if (!moved) continue;
    if (change.before) composites_named.insert(change.before->values.at(0).bytes);
    if (change.after) composites_named.insert(change.after->values.at(0).bytes);
  }
  if (types_changed || types_unlisted) c.functions->types_changed(affected ? &*affected : nullptr, &composites_named);
  if (std::ranges::any_of(changes.records, [](const db::RecordChange& change) {
        return change.table == "Property Table" && change.key.bytes == "Program Information.Preferred Root Namespace Category";
      })) {
    c.functions->class_root_changed();
  }
  if (references_changed) {
    for (const program::Address& to : c.refs->apply(program, changes)) {
      if (is_memory(to)) c.refs_to_stale.insert(to);
    }
    if (!c.refs_to_stale.empty()) c.refs_to_dirty.store(true, std::memory_order_release);
    if (c.entry_points_version != c.refs->entry_points_version()) {
      c.entry_points_version = c.refs->entry_points_version();
      const auto& all = c.refs->entry_points();
      if (c.entry_points_reset != c.refs->entry_points_reset() || c.entry_points_counted > all.size()) {
        c.entry_points_reset = c.refs->entry_points_reset();
        c.entry_points.clear();
        c.entry_points_counted = 0;
      }
      for (; c.entry_points_counted < all.size(); ++c.entry_points_counted) ++c.entry_points[all[c.entry_points_counted]];
    }
  }
  c.places.reset();
}

const std::vector<program::SourceMapEntry>& ListingModel::source_map() const { return ctx_->source_map; }

std::optional<std::string> ListingModel::source_map_hover(Address unit, std::size_t row) const {
  const Context& c = *ctx_;
  const std::optional<CodeUnit> cu = c.unit_at(unit);
  if (!cu) return std::nullopt;
  const std::vector<const program::SourceMapEntry*> entries = c.source_map_entries(cu->address, cu->end());
  if (row >= entries.size()) return std::nullopt;
  const program::SourceMapEntry& e = *entries[row];
  const auto file = c.source_files.find(e.file_id);
  return (file == c.source_files.end() ? std::string() : file->second.path) + ":" + std::to_string(e.line);
}

std::optional<std::string> ListingModel::data_path_at(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->data == nullptr) return std::nullopt;
  std::string path;
  if (const program::Symbol* s = primary_symbol(cu->address)) {
    path = symbols().shown_name(*s);
  } else if (has_dynamic_symbol(cu->address)) {
    path = dynamic_name(cu->address);
  } else {
    path = program::ghidra_address_string(cu->address);
  }
  DataComponent data = ctx_->item(*cu->data);
  while (!ctx_->is_union(data.type)) {
    std::vector<DataComponent> holding = ctx_->components_containing(data, a.offset - data.address.offset);
    const auto it = std::ranges::find_if(holding, [](const DataComponent& d) { return d.length > 0; });
    if (it == holding.end()) break;
    data = std::move(*it);
    path += data.field_name.starts_with('[') ? data.field_name : "." + data.field_name;
  }
  if (const std::uint64_t left = a.offset - data.address.offset; left != 0) {
    char buf[32];
    std::snprintf(buf, sizeof buf, " + 0x%llx", static_cast<unsigned long long>(left));
    path += buf;
  }
  return path;
}

std::vector<ListingModel::AddressFact> ListingModel::describe_address(Address a) const {
  std::vector<AddressFact> out;
  const auto hex = [](std::uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
    return std::string(buf);
  };
  const program::Program& p = program();
  if (const Address base = p.image_base(); a.space == base.space && a.offset >= base.offset) out.push_back({"imagebase", "Image base offset", hex(a.offset - base.offset)});
  if (const program::MemoryBlock* b = p.block_at(a)) out.push_back({"block", b->name, b->name + " + " + hex(a.offset - b->start.offset)});
  if (const program::Function* f = function_containing(a)) {
    const std::string name = symbols().shown_name(*f->symbol);
    out.push_back({"function", name, a == f->entry ? name : name + " + " + hex(a.offset - f->entry.offset)});
  }
  if (auto path = data_path_at(a)) out.push_back({"data", "Data", *path});
  if (auto source = p.byte_source(a)) out.push_back({"file", source->file, hex(source->offset)});
  const Context& c = *ctx_;
  if (const std::optional<CodeUnit> cu = c.unit_at(containing(a).value_or(a))) {
    for (const program::SourceMapEntry* e : c.source_map_entries(cu->address, cu->end())) {
      const auto file = c.source_files.find(e->file_id);
      if (file != c.source_files.end()) out.push_back({"source", "Source", file->second.path + ":" + std::to_string(e->line)});
    }
  }
  return out;
}

std::vector<ListingModel::IsaMode> ListingModel::isa_modes() const {
  // By processor: a field's name means a mode only in its own language family (ARM's context has
  // an ISA_MODE too).
  struct Known {
    const char* processor;
    const char* field;
    const char* off;
    const char* on;
  };
  static constexpr Known kKnown[] = {{"ARM", "TMode", "ARM", "Thumb"}, {"MIPS", "ISA_MODE", "MIPS", "MIPS16/microMIPS"}, {"PowerPC", "vle", "Book E", "VLE"}};
  const std::string& language = program().language_id();
  const std::string processor = language.substr(0, language.find(':'));
  std::vector<IsaMode> out;
  for (const Known& k : kKnown) {
    if (processor != k.processor) continue;
    const program::Register* r = program().registers().find(k.field);
    if (r == nullptr || !r->context) continue;
    out.push_back({k.field, 0, k.off});
    out.push_back({k.field, 1, k.on});
  }
  return out;
}

std::vector<ListingModel::DecodedLine> ListingModel::decode_preview(Address a, int count, const std::optional<std::pair<std::string, std::uint64_t>>& mode) {
  std::vector<DecodedLine> out;
  const program::Program& p = program();
  program::InstructionReader& reader = instruction_reader();
  const program::Register* reg = reader.context_register();
  program::ContextFlow flow(p, reg, register_context());
  // The mode asked for holds all the way, over what's stored at the addresses after the first.
  std::optional<program::ContextValue> forced;
  if (reg != nullptr) {
    program::ContextValue v = flow.value(a).value_or(flow.default_value(a));
    if (mode) {
      if (const program::Register* field = p.registers().find(mode->first); field != nullptr && field->context) {
        forced = program::context_value(*field, p.registers().base(*field), mode->second);
        v = v.under(*forced);
      }
    }
    flow.set_current(v);
  }
  const auto hex = [](const std::vector<std::byte>& bytes) {
    std::string s;
    char b[4];
    for (std::size_t i = 0; i < bytes.size(); ++i) {
      std::snprintf(b, sizeof b, i == 0 ? "%02x" : " %02x", static_cast<unsigned>(bytes[i]));
      s += b;
    }
    return s;
  };
  Address at = a;
  for (int i = 0; i < count; ++i) {
    if (const program::DefinedData* d = defined_data_containing(at)) {
      out.push_back({at, 0, {}, "defined data (" + program::ghidra_address_string(d->address) + ")", true});
      break;
    }
    const std::vector<std::uint32_t> words = reg != nullptr ? flow.words() : std::vector<std::uint32_t>();
    auto parsed = reader.parse(at, words, false);
    if (!parsed) {
      out.push_back({at, 0, {}, "not an instruction: " + parsed.error().message, true});
      break;
    }
    const int length = std::max(1, parsed->instruction.length);
    out.push_back({at, length, hex(parsed->bytes), parsed->instruction.text(), false});
    if (reg != nullptr) flow.apply_commits(parsed->commits, at);
    if (at.offset > at.space->max_offset() - static_cast<std::uint64_t>(length)) break;
    at = Address{at.space, at.offset + static_cast<std::uint64_t>(length)};
    if (reg != nullptr) {
      flow.flow_to(at, false);
      if (forced) flow.set_current(flow.current().under(*forced));
    }
  }
  return out;
}

std::vector<ListingModel::Linkage> ListingModel::external_linkage(Address external) const {
  std::vector<Linkage> out;
  if (external.space == nullptr || external.space->type != program::SpaceType::External) return out;
  std::set<Address> seen;
  for (const Xref& x : references_to(external)) {
    if (!x.from.valid() || (x.type != "DATA" && x.type != "EXTERNAL_REF")) continue;
    const program::DefinedData* d = defined_data_containing(x.from);
    if (d == nullptr || d->address != x.from) continue;
    const program::DataTypeRecord* t = types().find(types().typedef_base(d->type));
    const bool pointer = t != nullptr && (t->kind == program::TypeKind::Pointer || (t->builtin != nullptr && t->builtin->kind == "pointer"));
    if (pointer && seen.insert(x.from).second) out.push_back({x.from, "pointer"});
  }
  // findExternalThunkLinkages: the thunks of the external function.
  if (const auto it = functions().external_entries().find(external); it != functions().external_entries().end()) {
    if (const std::vector<std::int64_t>* thunks = symbols().thunks_to(it->second->symbol->id)) {
      for (const std::int64_t id : *thunks) {
        if (const program::Function* f = functions().find(id); f != nullptr && f->entry.space->type != program::SpaceType::External && seen.insert(f->entry).second) {
          out.push_back({f->entry, "thunk"});
        }
      }
    }
  }
  std::ranges::sort(out, {}, &Linkage::address);
  return out;
}

std::optional<Address> ListingModel::through_pointer(Address a) const {
  const program::DefinedData* d = defined_data_containing(a);
  if (d == nullptr || d->address != a) return std::nullopt;
  const program::DataTypeRecord* t = types().find(types().typedef_base(d->type));
  if (t == nullptr || !(t->kind == program::TypeKind::Pointer || (t->builtin != nullptr && t->builtin->kind == "pointer"))) return std::nullopt;
  for (const Xref& x : references_from(a)) {
    if (x.primary && x.to.valid()) return x.to;
  }
  return std::nullopt;
}

std::optional<ListingModel::ExternalTarget> ListingModel::external_target(Address external) const {
  const program::Symbol* s = primary_symbol(external);
  if (s == nullptr || !symbols().external(*s)) return std::nullopt;
  ExternalTarget out;
  out.name = s->ext_original_name ? *s->ext_original_name : symbols().name(*s);
  out.address = s->ext_program_address;
  // The library: the namespace above it that's one.
  for (const program::Symbol* ns = symbols().find(s->parent); ns != nullptr; ns = symbols().find(ns->parent)) {
    if (ns->type != symbols().library_type) continue;
    out.library = symbols().name(*ns);
    if (ns->library_path && !ns->library_path->empty()) out.program = ns->library_path;
    break;
  }
  return out;
}

void Context::index_references_to(Address to) const {
  refs_to_.erase(to);
  if (std::vector<XRef> list = references_to_list(to); !list.empty()) refs_to_[to] = std::move(list);
}

std::vector<XRef> Context::references_to_list(Address to) const {
  // getReferencesTo: the address's stored sources, in their stored order, as the references they
  // are (entry points aside).
  std::vector<XRef> list;
  const auto sources = refs->to().find(to);
  if (sources == refs->to().end()) return list;
  for (const program::ReferenceTable::Source& src : sources->second) {
    if (!src.from.valid()) {
      list.push_back({nullptr, Address{}, true, false});
      continue;
    }
    auto it = refs->from().find(src.from);
    if (it == refs->from().end()) continue;
    for (const program::Reference& r : it->second) {
      if (r.to == to && r.op == src.op && r.type == src.type) {
        list.push_back({&r, r.from, false, false});
        break;
      }
    }
  }
  return list;
}

std::vector<ListingModel::StoredSymbol> ListingModel::symbols_at(program::Address a) const {
  const Context& c = *ctx_;
  std::vector<StoredSymbol> out;
  const auto at = c.symbols_at.find(a);
  if (at == c.symbols_at.end()) return out;
  for (const program::Symbol* s : at->second) {
    out.push_back({s->id, c.symbols->name(*s), c.symbols->shown_name(*s), c.symbols->primary(*s), s->type == c.symbols->function_type,
                   c.symbols->provenance(*s)});
  }
  return out;
}

std::vector<program::Address> ListingModel::symbol_addresses(program::Address first, program::Address last) const {
  std::vector<program::Address> out;
  for (auto it = ctx_->symbols_at.lower_bound(first); it != ctx_->symbols_at.end() && it->first <= last; ++it) {
    if (it->first.space == first.space) out.push_back(it->first);
  }
  return out;
}

std::vector<ListingModel::DataScalar> ListingModel::data_scalars(const program::DefinedData& data) const {
  const Context& c = *ctx_;
  std::vector<DataScalar> out;
  const auto leaf = [&](const DataComponent& d) {
    const program::DataTypeRecord* t = c.types->find(c.types->typedef_base(d.type));
    if (t == nullptr || d.length <= 0 || d.length > 8) return;
    bool is_signed = false;
    int length = d.length;
    if (t->kind == program::TypeKind::Enum) {
      is_signed = true;
    } else if (t->kind == program::TypeKind::Builtin && t->builtin != nullptr && t->builtin->repr == "AbstractIntegerDataType") {
      is_signed = t->builtin->is_signed == 1;
    } else if (t->kind == program::TypeKind::Builtin && t->builtin != nullptr && t->builtin->repr.starts_with("Undefined") && t->builtin->repr != "UndefinedDataType") {
      is_signed = true;
    } else {
      return;
    }
    std::uint64_t raw = 0;
    const bool read = t->kind != program::TypeKind::Enum || length == 1 || length == 2 || length == 4 || length == 8;
    if (read) {
      const std::vector<std::uint8_t> b = c.bytes(d.address, length);
      if (b.size() != static_cast<std::size_t>(length)) return;  // not initialized: no value
      for (int i = 0; i < length; ++i) raw = (raw << 8) | b[static_cast<std::size_t>(c.program->big_endian() ? i : length - 1 - i)];
    }
    DataScalar s{d.address, length, static_cast<std::int64_t>(raw), length * 8, is_signed};
    if (is_signed && length < 8 && ((raw >> (length * 8 - 1)) & 1) != 0) s.value = static_cast<std::int64_t>(raw | (~std::uint64_t{0} << (length * 8)));
    out.push_back(s);
  };
  const DataComponent top = c.item(data);
  if (c.component_count(top) == 0) {
    leaf(top);
    return out;
  }
  // Bitmap and icon resources have components, which ScalarSearchModel doesn't walk.
  if (const program::DataTypeRecord* t = c.types->find(data.type); t != nullptr && t->builtin != nullptr &&
                                                                    (t->builtin->class_name == "BitmapResourceDataType" || t->builtin->class_name == "IconResourceDataType")) {
    return out;
  }
  std::function<void(const DataComponent&)> walk = [&](const DataComponent& d) {
    if (c.component_count(d) == 0) {
      leaf(d);
      return;
    }
    for (const DataComponent& child : c.components(d)) walk(child);
  };
  walk(top);
  return out;
}

std::optional<program::Address> ListingModel::next_comment(program::Address from) const {
  const auto it = ctx_->comments.lower_bound(from);
  if (it == ctx_->comments.end()) return std::nullopt;
  return it->first;
}

std::optional<std::string> ListingModel::comment_at(program::Address a, int kind) const {
  const auto at = ctx_->comments.find(a);
  if (at == ctx_->comments.end() || kind < 0 || kind >= static_cast<int>(CommentSlots::size())) return std::nullopt;
  const std::optional<std::string_view> text = at->second[static_cast<std::size_t>(kind)];
  return text ? std::optional<std::string>(*text) : std::nullopt;
}

std::string ListingModel::fixup_comment(std::string_view text, program::Address a) const { return fixup_annotations(*ctx_, text, a); }

std::vector<Run> ListingModel::comment_runs(const std::string& line) const { return comment_element(*ctx_, line, Style::Comment).runs; }

void ListingModel::mark_unsaved(program::Address a, int delta) {
  ++ctx_->unsaved_generation;
  auto& unsaved = ctx_->unsaved;
  const int now = (unsaved.contains(a) ? unsaved[a] : 0) + delta;
  if (now <= 0) {
    unsaved.erase(a);
  } else {
    unsaved[a] = now;
  }
}

void ListingModel::clear_unsaved() {
  ++ctx_->unsaved_generation;
  ctx_->unsaved.clear();
}

void ListingModel::set_show_guesses(bool on) { ctx_->symbols->set_show_guesses(on); }

void ListingModel::set_plain_names(std::map<std::int64_t, std::string> names) { ctx_->symbols->set_plain_names(std::move(names)); }

const std::map<program::Address, int>& ListingModel::unsaved() const { return ctx_->unsaved; }

std::uint64_t ListingModel::unsaved_generation() const { return ctx_->unsaved_generation; }

ListingModel::Config ListingModel::default_config(const program::Program& program) {
  Config c;
  c.formats = Formats::defaults(program.profile());
  c.options = Options::defaults(program.profile());
  return c;
}

Result<std::unique_ptr<ListingModel>> ListingModel::open(const program::Program& program, Config config) {
  std::unique_ptr<ListingModel> m(new ListingModel());
  Context& c = *m->ctx_;
  c.program = &program;
  c.config = std::move(config);
  c.templates = template_options(c.config.options);
  c.default_formats = c.config.formats;
  auto mark = std::chrono::steady_clock::now();
  const auto stage = [&](std::string_view name) {
    if (!c.config.trace) return;
    const auto now = std::chrono::steady_clock::now();
    c.config.trace(name, std::chrono::duration<double, std::milli>(now - mark).count());
    mark = now;
  };
  // Each task's own time, for the trace: which one the open waits on.
  std::mutex took_mutex;
  std::vector<std::pair<std::string_view, double>> took;
  class Timer {
   public:
    Timer(std::mutex& lock, std::vector<std::pair<std::string_view, double>>* into, std::string_view what) : lock_(lock), into_(into), name_(what) {}
    Timer(const Timer&) = delete;
    Timer& operator=(const Timer&) = delete;
    ~Timer() { done(); }
    /// This part done; the next one, under another name, from now.
    void next(std::string_view what) {
      done();
      name_ = what;
      start_ = std::chrono::steady_clock::now();
    }

   private:
    void done() {
      if (into_ == nullptr) return;
      const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start_).count();
      const std::scoped_lock held(lock_);
      into_->emplace_back(name_, ms);
    }
    std::mutex& lock_;
    std::vector<std::pair<std::string_view, double>>* into_;
    std::string_view name_;
    std::chrono::steady_clock::time_point start_ = std::chrono::steady_clock::now();
  };
  const auto timer = [&](std::string_view name) { return Timer(took_mutex, c.config.trace ? &took : nullptr, name); };
  const auto tasks_took = [&] {
    if (!c.config.trace) return;
    for (const auto& [name, ms] : took) c.config.trace(std::string("  ") + std::string(name), ms);
    took.clear();
  };
  auto types = program::DataTypeManager::load(program);
  if (!types) return std::unexpected(types.error());
  c.types.emplace(std::move(*types));
  stage("types");
  // The tables are independent reads of the database, which reads from many threads at once:
  // they load together, each into its own part of the context. The functions, the symbols by
  // address and the operand markup are made of the symbols, so they start once those are read.
  const auto task = [](auto f) { return std::async(std::launch::async, std::move(f)); };
  auto symbols = task([&]() -> Result<void> {
    const Timer t = timer("symbols");
    auto loaded = program::SymbolTable::load(program);
    if (!loaded) return std::unexpected(loaded.error());
    c.symbols.emplace(std::move(*loaded));
    return {};
  });
  auto records = task([&]() -> Result<void> {
    auto loaded = program::ProvenanceRecords::load(program);
    if (!loaded) return std::unexpected(loaded.error());
    *c.records = std::move(*loaded);
    return {};
  });
  auto references = task([&]() -> Result<void> {
    Timer t = timer("references");
    auto refs = program::ReferenceTable::load(program);
    if (!refs) return std::unexpected(refs.error());
    c.refs.emplace(std::move(*refs));
    // What lists each address, and how many entry-point references each has: they need only these.
    t.next("references to, entry points");
    // Each address's list made in parts on the CPUs there are (each reads only the references),
    // then all put in at the end, in address order.
    std::vector<Address> targets;
    for (const auto& [to, sources] : c.refs->to()) {
      if (is_memory(to)) targets.push_back(to);
    }
    constexpr std::size_t kSmallest = 16384;  // addresses a thread is worth starting for
    const std::size_t parts = std::clamp<std::size_t>(targets.size() / kSmallest, 1, static_cast<std::size_t>(std::max(usable_cpus(), 1)));
    std::vector<std::vector<std::vector<XRef>>> made(parts);
    const auto make = [&](std::size_t p) {
      const std::size_t from = targets.size() * p / parts, to = targets.size() * (p + 1) / parts;
      made[p].reserve(to - from);
      for (std::size_t i = from; i < to; ++i) made[p].push_back(c.references_to_list(targets[i]));
    };
    {
      std::vector<std::future<void>> running;
      for (std::size_t p = 1; p < parts; ++p) running.push_back(task([&, p] { make(p); }));
      make(0);
      for (auto& r : running) r.get();
    }
    std::size_t i = 0;
    for (std::vector<std::vector<XRef>>& part : made) {
      for (std::vector<XRef>& list : part) {
        if (!list.empty()) c.refs_to_.emplace_hint(c.refs_to_.end(), targets[i], std::move(list));
        ++i;
      }
    }
    for (const Address& a : c.refs->entry_points()) {
      if (c.entry_points.empty() || c.entry_points.rbegin()->first < a) {
        c.entry_points.emplace_hint(c.entry_points.end(), a, 1);
      } else {
        ++c.entry_points[a];
      }
    }
    c.entry_points_version = c.refs->entry_points_version();
    c.entry_points_reset = c.refs->entry_points_reset();
    c.entry_points_counted = c.refs->entry_points().size();
    return {};
  });
  auto instructions = task([&]() -> Result<void> {
    Timer t = timer("instructions");
    auto reader = program::InstructionReader::open(program);
    if (!reader) return std::unexpected(reader.error());
    c.instructions.emplace(std::move(*reader));
    t.next("code units");
    // The code units next: they need only the types and the instructions, not the functions.
    auto code = program::CodeUnits::load(program, *c.types, *c.instructions);
    if (!code) return std::unexpected(code.error());
    c.code.emplace(std::move(*code));
    return {};
  });
  auto data_and_settings = task([&]() -> Result<void> {
    const Timer t = timer("data settings");
    auto settings = program::DataSettings::load(program);
    if (!settings) return std::unexpected(settings.error());
    c.settings.emplace(std::move(*settings));
    return {};
  });
  auto annotations = task([&]() -> Result<void> {
    const Timer t = timer("registers, comments, bookmarks, source map");
    auto registers = program::ProgramContext::load(program);
    if (!registers) return std::unexpected(registers.error());
    c.registers.emplace(std::move(*registers));
    auto colors = program.color_ranges();
    if (!colors) return std::unexpected(colors.error());
    c.colors = std::move(*colors);
    auto props = program.property_values();
    if (!props) return std::unexpected(props.error());
    for (const program::PropertyValue& v : *props) {
      // CallDepthChangeInfo's stack depth changes.
      if (v.map == "StackDepthChange" && v.kind == program::PropertyValue::Int) c.stack_depth_changes[v.address] = v.number;
      if (v.map == "Space" && v.kind == program::PropertyValue::Int) c.spaces[v.address] = v.number;
    }
    auto comments = program.comments();
    if (!comments) return std::unexpected(comments.error());
    for (program::Comment& cm : *comments) {
      if (cm.kind >= 0 && cm.kind < 5) c.comments[cm.address].set(static_cast<std::size_t>(cm.kind), cm.text);
    }
    auto bookmarks = program.bookmarks();
    if (!bookmarks) return std::unexpected(bookmarks.error());
    for (program::Bookmark& b : *bookmarks) c.bookmarks.emplace(b.address, std::move(b));
    auto files = program.source_files();
    if (!files) return std::unexpected(files.error());
    for (program::SourceFile& f : *files) c.source_files.emplace(f.id, std::move(f));
    auto source_map = program.source_map();
    if (!source_map) return std::unexpected(source_map.error());
    c.source_map = std::move(*source_map);
    std::ranges::sort(c.source_map, [](const program::SourceMapEntry& x, const program::SourceMapEntry& y) {
      return std::tie(x.base, x.key) < std::tie(y.base, y.key);
    });
    return {};
  });
  // Every task finishes before any error returns: they write into the context.
  std::optional<Error> failed;
  const auto join = [&](std::future<Result<void>>& f) {
    if (!f.valid()) return;
    if (auto r = f.get(); !r && !failed) failed = r.error();
  };
  join(symbols);
  join(records);
  std::future<Result<void>> by_address, functions;
  std::future<Result<program::OperandMarkup>> markup;
  if (!failed) {
    c.symbols->set_records(c.records.get());
    by_address = task([&]() -> Result<void> {
      const Timer t = timer("symbols by address");
      // Sorted by address, and by id at each, first: then each goes in at the end.
      std::vector<std::pair<Address, const program::Symbol*>> sorted;
      sorted.reserve(c.symbols->all().size());
      for (const program::Symbol& s : c.symbols->all()) {
        if (is_memory(s.address) || (s.address.valid() && s.address.space->type == program::SpaceType::External)) sorted.emplace_back(s.address, &s);
      }
      const auto before = [](const auto& x, const auto& y) { return x.first != y.first ? x.first < y.first : x.second->id < y.second->id; };
      if (!std::ranges::is_sorted(sorted, before)) std::ranges::sort(sorted, before);
      for (const auto& [a, s] : sorted) {
        if (c.symbols_at.empty() || c.symbols_at.rbegin()->first != a) {
          c.symbols_at.emplace_hint(c.symbols_at.end(), a, std::vector<const program::Symbol*>{s});
        } else {
          c.symbols_at.rbegin()->second.push_back(s);
        }
      }
      return {};
    });
    // The markup only refers to the functions: it's made beside them, with the manager they're
    // moved into once read.
    c.functions.emplace();
    functions = task([&]() -> Result<void> {
      const Timer t = timer("functions");
      auto loaded = program::FunctionManager::load(program, *c.symbols, *c.types);
      if (!loaded) return std::unexpected(loaded.error());
      *c.functions = std::move(*loaded);
      return {};
    });
  }
  join(references);
  join(instructions);
  join(data_and_settings);
  if (!failed) {
    markup = task([&]() -> Result<program::OperandMarkup> {
      const Timer t = timer("operand markup");
      return program::OperandMarkup::create(program, *c.symbols, *c.refs, *c.functions, *c.types, operand_format(c.config.options), *c.code,
                                            *c.settings);
    });
  }
  join(annotations);
  join(by_address);
  join(functions);
  if (markup.valid()) {
    auto made = markup.get();
    if (made) {
      c.markup.emplace(std::move(*made));
    } else if (!failed) {
      failed = made.error();
    }
  }
  if (failed) return std::unexpected(*failed);
  stage("tables (symbols, functions, references, instructions, data, comments …)");
  tasks_took();

  for (const program::MemoryBlock& b : program.blocks()) c.blocks.push_back(&b);
  std::ranges::sort(c.blocks, {}, [](const program::MemoryBlock* b) { return b->start; });
  std::uint64_t at = 0;
  for (const program::MemoryBlock* b : c.blocks) {
    c.block_index.push_back(at);
    at += b->length;
  }
  // RefType's classification, by name.
  for (const auto& e : program.profile().ref_types) {
    const std::string_view n = e.name;
    RefKind k;
    k.data = n == "THUNK" || n == "DATA" || n == "PARAM" || n == "DATA_IND" || n == "READ" || n == "WRITE" ||
             n == "READ_WRITE" || n == "READ_IND" || n == "WRITE_IND" || n == "READ_WRITE_IND" || n == "EXTERNAL_REF";
    k.read = n == "READ" || n == "READ_WRITE" || n == "READ_IND" || n == "READ_WRITE_IND";
    k.write = n == "WRITE" || n == "READ_WRITE" || n == "WRITE_IND" || n == "READ_WRITE_IND";
    k.indirect = n == "DATA_IND" || n == "READ_IND" || n == "WRITE_IND" || n == "READ_WRITE_IND" || n == "INDIRECTION";
    k.call = n == "UNCONDITIONAL_CALL" || n == "CONDITIONAL_CALL" || n == "COMPUTED_CALL" || n == "CALL_TERMINATOR" ||
             n == "COMPUTED_CALL_TERMINATOR" || n == "CONDITIONAL_CALL_TERMINATOR" || n == "CONDITIONAL_COMPUTED_CALL" ||
             n == "CALL_OVERRIDE_UNCONDITIONAL" || n == "CALLOTHER_OVERRIDE_CALL";
    k.jump = n == "UNCONDITIONAL_JUMP" || n == "CONDITIONAL_JUMP" || n == "COMPUTED_JUMP" || n == "CONDITIONAL_COMPUTED_JUMP" ||
             n == "JUMP_TERMINATOR" || n == "JUMP_OVERRIDE_UNCONDITIONAL" || n == "CALLOTHER_OVERRIDE_JUMP";
    c.ref_kinds[e.id] = k;
    if (n == "THUNK") c.thunk_type = e.id;
  }
  stage("blocks, reference kinds");
  return m;
}

void ListingModel::set_scope(const std::optional<program::AddressSet>& scope) {
  if (!scope) {
    view_->scope.reset();
    return;
  }
  auto made = std::make_shared<ViewState::Scope>();
  // The scope's addresses in memory, in the index's order (the blocks').
  for (const program::MemoryBlock* b : ctx_->blocks) {
    program::AddressSet in;
    in.add(b->start, b->end());
    made->set.add(in.intersection(*scope));
  }
  for (const program::AddressSet::Range& r : made->set.ranges()) {
    made->starts.push_back(made->size);
    made->ranges.push_back(r);
    made->size += r.last.offset - r.first.offset + 1;
  }
  view_->scope = std::move(made);
}

const program::AddressSet* ListingModel::scope() const { return view_->scope != nullptr ? &view_->scope->set : nullptr; }

std::optional<Address> ListingModel::first() const {
  if (const auto& s = view_->scope) return s->ranges.empty() ? std::nullopt : containing(s->ranges.front().first);
  if (ctx_->blocks.empty()) return std::nullopt;
  return ctx_->blocks.front()->start;
}

bool ListingModel::is_function_open(Address entry) const { return view_->function_open(entry); }

void ListingModel::set_function_open(Address entry, bool open) {
  if (open == view_->functions_open) {
    view_->toggled_functions.erase(entry);
  } else {
    view_->toggled_functions.insert(entry);
  }
}

void ListingModel::set_all_functions_open(bool open) {
  view_->functions_open = open;
  view_->toggled_functions.clear();
}

bool ListingModel::is_open(Address data, const std::vector<int>& path) const { return view_->data_open(data, path); }

void ListingModel::set_open(Address data, const std::vector<int>& path, bool open) {
  if (open) {
    view_->open_data(data, path);
  } else {
    view_->close_data(data, path);
  }
}

bool ListingModel::are_variables_open(Address entry) const { return view_->function_variables_open(entry); }

void ListingModel::set_variables_open(Address entry, bool open) {
  if (open == view_->variables_open) {
    view_->toggled_variables.erase(entry);
  } else {
    view_->toggled_variables.insert(entry);
  }
}

void ListingModel::set_all_variables_open(bool open) {
  view_->variables_open = open;
  view_->toggled_variables.clear();
}

bool ListingModel::all_variables_open() const { return view_->variables_open; }

namespace {

/// DataOpenCloseManager.toggleDataRecursively: the data opened or closed, and each component at
/// every depth, but an array's elements that don't open.
void toggle_recursively(const Context& c, ViewState& view, const DataComponent& data, bool open) {
  const int count = c.component_count(data);
  if (count == 0) return;
  if (view.data_open(data.address, data.path) != open) {
    if (open) {
      view.open_data(data.address, data.path);
    } else {
      view.close_data(data.address, data.path);
    }
  }
  if (const program::DataTypeRecord* r = c.types->find(c.types->typedef_base(data.type)); r != nullptr && r->kind == program::TypeKind::Array) {
    if (auto first = c.component(data, 0); !first || c.component_count(*first) == 0) return;
  }
  for (int i = 0; i < count; ++i) {
    if (auto d = c.component(data, i)) toggle_recursively(c, view, *d, open);
  }
}

}  // namespace

bool ListingModel::set_data_open_recursively(Address a, const std::vector<int>& path, bool open) {
  const Context& c = *ctx_;
  const program::CodeUnit* unit = c.code->containing(a);
  if (unit == nullptr || unit->data == nullptr) return false;
  std::optional<DataComponent> data = c.item(*unit->data);
  for (const int index : path) {
    if (!data) break;
    data = c.component(*data, index);
  }
  if (!data || c.component_count(*data) == 0) return false;
  toggle_recursively(c, *view_, *data, open);
  return true;
}

void ListingModel::set_data_open_in(const program::AddressSet& within, bool open) {
  // toggleAllDataInAddresses: each defined data starting in the set.
  const Context& c = *ctx_;
  for (const program::AddressSet::Range& r : within.ranges()) {
    for (auto it = c.code->data().lower_bound(r.first); it != c.code->data().end() && it->first <= r.last; ++it) {
      toggle_recursively(c, *view_, c.item(it->second), open);
    }
  }
}

namespace {

/// toggleDataRecursively's nested part: each component, and each of theirs.
void open_recursively(const Context& c, ViewState& view, const DataComponent& data) {
  const int count = c.component_count(data);
  if (count == 0) return;
  if (!view.data_open(data.address, data.path)) view.open_data(data.address, data.path);
  for (int i = 0; i < count; ++i) {
    if (auto d = c.component(data, i)) open_recursively(c, view, *d);
  }
}

}  // namespace

void ListingModel::open_all_data() {
  Context& c = *ctx_;
  for (const auto& [address, d] : c.code->data()) {
    const DataComponent item = c.item(d);
    const int count = c.component_count(item);
    if (count == 0) continue;
    if (!view_->data_open(item.address, item.path)) view_->open_data(item.address, item.path);
    // An array of what doesn't open is done.
    if (auto first = c.component(item, 0); !first || (c.types->find(c.types->typedef_base(d.type))->kind == program::TypeKind::Array && c.component_count(*first) == 0)) continue;
    for (int i = 0; i < count; ++i) {
      if (auto component = c.component(item, i)) open_recursively(c, *view_, *component);
    }
  }
}

bool ListingModel::is_gap(Address a) const {
  const Context& c = *ctx_;
  // A scope's gaps: the first line of each of its ranges but the first.
  if (const auto& s = view_->scope; s != nullptr && !s->ranges.empty()) {
    if (const auto r = s->set.range_from(a); r && r->first != s->ranges.front().first && containing(r->first) == a) return true;
  }
  if (c.blocks.empty() || a == c.blocks.front()->start) return false;
  const auto it = std::lower_bound(c.blocks.begin(), c.blocks.end(), a, [](const program::MemoryBlock* b, Address at) { return b->start < at; });
  if (it == c.blocks.end() || (*it)->start != a) return false;
  const program::MemoryBlock& before = **std::prev(it);
  return before.start.space != a.space || before.end().offset + 1 != a.offset;
}

namespace {

/// findOpenDataAfter: the next address of open data past `a`, at any depth.
std::optional<Address> open_data_after(const Context& c, const ViewState& view, Address a, const DataComponent& parent) {
  const bool in_union = c.is_union(parent.type);
  std::optional<DataComponent> data;
  if (in_union) {
    const int index = view.open_index(parent.address, parent.path);
    if (index < 0) return std::nullopt;
    data = c.component(parent, index);
  } else {
    std::uint64_t offset = a.offset - parent.address.offset;
    if (auto found = c.components_containing(parent, offset); !found.empty()) data = std::move(found.front());
    if (!data && c.is_structure(parent.type)) {
      // Filler between components: on to the next one.
      for (++offset; offset < static_cast<std::uint64_t>(parent.length); ++offset) {
        if (auto found = c.components_containing(parent, offset); !found.empty()) return found.front().address;
      }
    }
  }
  if (!data) return std::nullopt;
  if (c.component_count(*data) > 0 && view.data_open(data->address, data->path)) {
    if (auto inner = open_data_after(c, view, a, *data)) return inner;
  }
  if (in_union) {
    if (data->last() > a) return data->last();
    if (parent.last() > a) return parent.last();
    return std::nullopt;
  }
  const int count = c.component_count(parent);
  for (int index = data->path.back() + 1; index < count; ++index) {
    auto next = c.component(parent, index);
    if (next && a < next->address) return next->address;
  }
  return std::nullopt;
}

/// getOpenDataAtAddress.
std::optional<DataComponent> open_data_holding(const Context& c, const ViewState& view, const DataComponent& parent, Address a) {
  if (c.is_union(parent.type)) {
    const int index = view.open_index(parent.address, parent.path);
    if (index < 0) return std::nullopt;
    return c.component(parent, index);
  }
  auto found = c.components_containing(parent, a.offset - parent.address.offset - 1);
  if (found.empty()) return std::nullopt;
  return std::move(found.back());
}

/// findOpenDataBefore.
std::optional<Address> open_data_before(const Context& c, const ViewState& view, Address a, const DataComponent& parent) {
  if (parent.address == a) return std::nullopt;
  auto data = open_data_holding(c, view, parent, a);
  if (!data) return Address{a.space, a.offset - 1};
  if (c.component_count(*data) > 0 && view.data_open(data->address, data->path)) {
    if (auto inner = open_data_before(c, view, a, *data)) return inner;
  }
  if (data->address != a) return data->address;
  const int index = data->path.back();
  if (index > 0) {
    if (auto previous = c.component(parent, index - 1); previous && previous->address != a) return previous->address;
  }
  return std::nullopt;
}

/// Whether nothing shows at an address inside open data: an array's element on a line of its
/// array, or filler. A view skips it, as Ghidra's address map drops addresses with no layout.
bool shows_nothing(const Context& c, const ViewState& view, Address a) {
  if (view.open_levels.empty()) return false;  // the usual case, on every step through the listing
  const CodeUnit* top = c.defined_containing(a);
  if (top == nullptr || top->data == nullptr || top->address == a) return false;
  const std::vector<DataComponent> list = c.open_data_at(view, *top, a);
  return std::ranges::none_of(list, [&](const DataComponent& d) { return c.data_format(d).has_value(); });
}

}  // namespace

std::optional<Address> ListingModel::after(Address a) const {
  const Context& c = *ctx_;
  std::optional<Address> next = a;
  do {
    next = step_after(*next);
    // isInClosedFunction: past a closed function's body range.
    for (int guard = 0; next && c.hidden(*view_, *next) && guard < 1 << 20; ++guard) {
      auto end = c.body_range_end(*next);
      if (!end) break;
      next = step_after(*end);
    }
    // A scope: on to its next range, from the code unit holding its start.
    if (next && view_->scope != nullptr && !view_->scope->set.intersects(*next, unit_end(*next))) {
      const auto r = view_->scope->set.range_from(*next);
      next = r ? containing(r->first) : std::nullopt;
    }
  } while (next && shows_nothing(c, *view_, *next));
  return next;
}

std::optional<Address> ListingModel::step_after(Address a) const {
  const Context& c = *ctx_;
  if (const CodeUnit* top = c.defined_containing(a); top != nullptr && top->data != nullptr && view_->data_open(top->address, {})) {
    if (auto next = open_data_after(c, *view_, a, c.item(*top->data))) return next;
  }
  if (auto cu = c.unit_containing(a)) {
    const Address end = cu->end();
    if (end.offset < end.space->max_offset()) {
      const Address next{end.space, end.offset + 1};
      if (c.block_at(next) != nullptr) return next;
    }
    a = end;
  }
  const program::MemoryBlock* b = c.block_after(a);
  if (b == nullptr) return std::nullopt;
  return b->start;
}

std::optional<Address> ListingModel::last() const {
  if (const auto& s = view_->scope) return s->ranges.empty() ? std::nullopt : containing(s->ranges.back().last);
  if (ctx_->blocks.empty()) return std::nullopt;
  return containing(ctx_->blocks.back()->end());
}

std::optional<Address> ListingModel::before(Address a) const {
  const Context& c = *ctx_;
  std::optional<Address> at = a;
  do {
    at = step_before(*at);
    // A scope: back to the code unit holding the last of it before here.
    if (at && view_->scope != nullptr && !view_->scope->set.intersects(*at, unit_end(*at))) {
      const auto below = view_->scope->set.last_below(*at);
      at = below ? containing(*below) : std::nullopt;
    }
  } while (at && shows_nothing(c, *view_, *at));
  return at;
}

std::optional<Address> ListingModel::step_before(Address a) const {
  const Context& c = *ctx_;
  const CodeUnit* top = c.defined_containing(a);
  const auto open = [&](const CodeUnit* u) { return u != nullptr && u->data != nullptr && view_->data_open(u->address, {}); };
  if (open(top) && a != top->address) {
    if (auto previous = open_data_before(c, *view_, a, c.item(*top->data))) return previous;
    return top->address;
  }
  if (auto cu = c.unit_containing(a)) a = cu->address;
  auto cu = c.unit_before(a);
  if (!cu) return std::nullopt;
  if (const CodeUnit* d = c.defined_containing(cu->address); open(d) && d->address == cu->address) return cu->end();
  if (!c.hidden(*view_, cu->address)) return cu->address;
  // getFirstAddressInClosedFunctionRange.
  const program::Function* f = c.function_containing(cu->address);
  for (const auto& [first, last] : f->body) {
    if (first.space != cu->address.space || cu->address < first || cu->address > last) continue;
    if (!c.hidden(*view_, first)) return first;
    return step_before(first);
  }
  return cu->address;
}

std::optional<Address> ListingModel::containing(Address a) const {
  if (auto cu = ctx_->unit_containing(a)) return cu->address;
  return std::nullopt;
}

std::optional<Address> ListingModel::find(std::string_view text) const {
  const Context& c = *ctx_;
  while (!text.empty() && text.front() == ' ') text.remove_prefix(1);
  while (!text.empty() && text.back() == ' ') text.remove_suffix(1);
  if (text.empty()) return std::nullopt;
  // An address: "[space:]hex", a leading 0x allowed.
  {
    const program::AddressSpace* space = c.program->addresses().default_space();
    std::string_view hex = text;
    if (auto colon = hex.rfind(':'); colon != std::string_view::npos) {
      std::string_view name = hex.substr(0, colon);
      if (name.ends_with(':')) name.remove_suffix(1);
      space = c.program->addresses().find(name);
      hex = hex.substr(colon + 1);
    }
    if (hex.starts_with("0x") || hex.starts_with("0X")) hex.remove_prefix(2);
    std::uint64_t v = 0;
    auto [p, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), v, 16);
    if (space != nullptr && !hex.empty() && ec == std::errc{} && p == hex.data() + hex.size()) {
      const Address a{space, v * std::max(1u, space->word_size)};
      if (c.block_at(a) != nullptr) return a;
    }
  }
  // A symbol, by name or full name.
  for (const program::Symbol& s : c.symbols->all()) {
    if (!s.address.valid() || c.block_at(s.address) == nullptr) continue;
    if (c.symbols->name(s) == text || c.symbols->shown_name(s) == text || c.symbols->path(s) == text || c.symbols->shown_path(s) == text) return s.address;
  }
  // An expression ("main+0x24", ".text + 10"), or a file offset (file(0x400)).
  if (text.find_first_of("+-*/%&|^~<>()") != std::string_view::npos) {
    if (const std::vector<Address> all = evaluate(text); !all.empty()) return all.front();
  }
  return std::nullopt;
}

namespace {

/// An expression's value: an address, or a number.
struct ExprValue {
  std::optional<Address> address;
  std::int64_t number = 0;
};

class AddressExpression {
 public:
  AddressExpression(const ListingModel& model, std::string_view text) : model_(model), text_(text) {}

  std::optional<ExprValue> parse(std::string& error) {
    auto v = or_expr();
    skip();
    if (!v) {
      error = error_.empty() ? "not an address expression" : error_;
      return std::nullopt;
    }
    if (pos_ != text_.size()) {
      error = "unexpected '" + std::string(text_.substr(pos_, 1)) + "'";
      return std::nullopt;
    }
    return v;
  }

 private:
  void skip() {
    while (pos_ < text_.size() && (text_[pos_] == ' ' || text_[pos_] == '\t')) ++pos_;
  }
  bool take(std::string_view op) {
    skip();
    if (text_.substr(pos_, op.size()) != op) return false;
    // "<" and ">" alone aren't operators, nor a shift's first half.
    pos_ += op.size();
    return true;
  }
  std::optional<ExprValue> fail(std::string why) {
    if (error_.empty()) error_ = std::move(why);
    return std::nullopt;
  }
  /// A binary operator on two values: an address and a number keep the address for + and -.
  std::optional<ExprValue> apply(char op, const ExprValue& a, const ExprValue& b) {
    if (op == '+' || op == '-') {
      if (a.address && !b.address) return ExprValue{Address{a.address->space, a.address->offset + static_cast<std::uint64_t>(op == '+' ? b.number : -b.number)}, 0};
      if (!a.address && b.address && op == '+') return ExprValue{Address{b.address->space, b.address->offset + static_cast<std::uint64_t>(a.number)}, 0};
      if (a.address && b.address && op == '-') return ExprValue{std::nullopt, static_cast<std::int64_t>(a.address->offset - b.address->offset)};
      if (a.address && b.address) return fail("two addresses can't be added");
    }
    const std::int64_t x = a.address ? static_cast<std::int64_t>(a.address->offset) : a.number;
    const std::int64_t y = b.address ? static_cast<std::int64_t>(b.address->offset) : b.number;
    switch (op) {
      case '+': return ExprValue{std::nullopt, x + y};
      case '-': return ExprValue{std::nullopt, x - y};
      case '*': return ExprValue{std::nullopt, x * y};
      case '/':
        if (y == 0) return fail("division by zero");
        return ExprValue{std::nullopt, x / y};
      case '%':
        if (y == 0) return fail("division by zero");
        return ExprValue{std::nullopt, x % y};
      case '&': return ExprValue{std::nullopt, x & y};
      case '|': return ExprValue{std::nullopt, x | y};
      case '^': return ExprValue{std::nullopt, x ^ y};
      case 'l': return ExprValue{std::nullopt, static_cast<std::int64_t>(static_cast<std::uint64_t>(x) << (y & 63))};
      case 'r': return ExprValue{std::nullopt, static_cast<std::int64_t>(static_cast<std::uint64_t>(x) >> (y & 63))};
      default: return fail("unknown operator");
    }
  }
  template <class Next>
  std::optional<ExprValue> binary(Next next, std::initializer_list<std::pair<std::string_view, char>> ops) {
    auto left = (this->*next)();
    while (left) {
      char op = 0;
      for (const auto& [text, code] : ops) {
        if (take(text)) {
          op = code;
          break;
        }
      }
      if (op == 0) break;
      auto right = (this->*next)();
      if (!right) return std::nullopt;
      left = apply(op, *left, *right);
    }
    return left;
  }
  std::optional<ExprValue> or_expr() { return binary(&AddressExpression::xor_expr, {{"|", '|'}}); }
  std::optional<ExprValue> xor_expr() { return binary(&AddressExpression::and_expr, {{"^", '^'}}); }
  std::optional<ExprValue> and_expr() { return binary(&AddressExpression::shift_expr, {{"&", '&'}}); }
  std::optional<ExprValue> shift_expr() { return binary(&AddressExpression::add_expr, {{"<<", 'l'}, {">>", 'r'}}); }
  std::optional<ExprValue> add_expr() { return binary(&AddressExpression::mul_expr, {{"+", '+'}, {"-", '-'}}); }
  std::optional<ExprValue> mul_expr() { return binary(&AddressExpression::unary, {{"*", '*'}, {"/", '/'}, {"%", '%'}}); }
  std::optional<ExprValue> unary() {
    if (take("-")) {
      auto v = unary();
      if (!v) return std::nullopt;
      if (v->address) return fail("an address can't be negated");
      return ExprValue{std::nullopt, -v->number};
    }
    if (take("~")) {
      auto v = unary();
      if (!v) return std::nullopt;
      if (v->address) return fail("an address can't be inverted");
      return ExprValue{std::nullopt, ~v->number};
    }
    return primary();
  }
  std::optional<ExprValue> primary() {
    if (take("(")) {
      auto v = or_expr();
      if (!v) return std::nullopt;
      if (!take(")")) return fail("a ')' is missing");
      return v;
    }
    skip();
    const std::size_t start = pos_;
    const auto word_char = [](char ch) {
      return std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_' || ch == '.' || ch == '$' || ch == '@' || ch == '?' || ch == ':' || ch == '!';
    };
    while (pos_ < text_.size() && word_char(text_[pos_])) ++pos_;
    if (pos_ == start) return fail(pos_ < text_.size() ? "unexpected '" + std::string(text_.substr(pos_, 1)) + "'" : "the expression ends too soon");
    const std::string_view word = text_.substr(start, pos_ - start);
    // A number in hex (AddressEvaluator's hex mode), 0x allowed.
    std::string_view hex = word;
    if (hex.starts_with("0x") || hex.starts_with("0X")) hex.remove_prefix(2);
    std::uint64_t v = 0;
    if (auto [p, ec] = std::from_chars(hex.data(), hex.data() + hex.size(), v, 16); !hex.empty() && ec == std::errc{} && p == hex.data() + hex.size()) {
      return ExprValue{std::nullopt, static_cast<std::int64_t>(v)};
    }
    // A symbol or an address, then a block's name (getAddressFromMemoryMap).
    if (auto a = model_.find(word)) return ExprValue{*a, 0};
    for (const program::MemoryBlock& b : model_.program().blocks()) {
      if (b.name == word) return ExprValue{b.start, 0};
    }
    return fail("no symbol or block is named " + std::string(word));
  }

  const ListingModel& model_;
  std::string_view text_;
  std::size_t pos_ = 0;
  std::string error_;
};

}  // namespace

std::vector<Address> ListingModel::evaluate(std::string_view text, std::string* error) const {
  while (!text.empty() && text.front() == ' ') text.remove_prefix(1);
  while (!text.empty() && text.back() == ' ') text.remove_suffix(1);
  std::string why;
  // GoToQuery's file(n): n in decimal, or hex after 0x.
  if (text.size() > 6 && (text.substr(0, 4) == "file" || text.substr(0, 4) == "FILE")) {
    std::string_view inner = text.substr(4);
    while (!inner.empty() && inner.front() == ' ') inner.remove_prefix(1);
    if (inner.starts_with('(') && inner.ends_with(')')) {
      inner = inner.substr(1, inner.size() - 2);
      while (!inner.empty() && inner.front() == ' ') inner.remove_prefix(1);
      while (!inner.empty() && inner.back() == ' ') inner.remove_suffix(1);
      const bool is_hex = inner.starts_with("0x") || inner.starts_with("0X");
      if (is_hex) inner.remove_prefix(2);
      std::uint64_t n = 0;
      if (auto [p, ec] = std::from_chars(inner.data(), inner.data() + inner.size(), n, is_hex ? 16 : 10); !inner.empty() && ec == std::errc{} && p == inner.data() + inner.size()) {
        std::vector<Address> out = program().addresses_at_file_offset(n);
        if (out.empty() && error != nullptr) *error = "no address shows that byte of the file";
        return out;
      }
    }
  }
  AddressExpression expr(*this, text);
  const std::optional<ExprValue> v = expr.parse(why);
  if (!v) {
    if (error != nullptr) *error = why;
    return {};
  }
  Address at = v->address ? *v->address : Address{program().addresses().default_space(), static_cast<std::uint64_t>(v->number)};
  if (containing(at)) return {at};
  if (error != nullptr) *error = program::ghidra_address_string(at) + " isn't in memory";
  return {};
}

std::vector<ListingModel::Flow> ListingModel::flows(Address first, Address last) const {
  const Context& c = *ctx_;
  std::vector<Flow> out;
  const auto flow_of = [&](const program::Reference& r) -> std::optional<Flow> {
    const RefKind k = c.kind(r.type);
    if (!k.jump || !r.to.valid() || c.block_at(r.to) == nullptr) return std::nullopt;
    Flow f{r.from, r.to, false, false};
    const auto it = std::ranges::find_if(c.program->profile().ref_types, [&](const auto& e) { return e.id == r.type; });
    if (it != c.program->profile().ref_types.end()) {
      const std::string_view n = it->name;
      f.conditional = n.starts_with("CONDITIONAL");
      f.computed = n.find("COMPUTED") != std::string_view::npos;
    }
    return f;
  };
  for (auto it = c.refs->from().lower_bound(first); it != c.refs->from().end() && it->first <= last; ++it) {
    for (const program::Reference& r : it->second) {
      if (auto f = flow_of(r)) out.push_back(*f);
    }
  }
  for (auto it = c.refs_to().lower_bound(first); it != c.refs_to().end() && it->first <= last; ++it) {
    for (const XRef& x : it->second) {
      if (x.ref == nullptr || (x.ref->from >= first && x.ref->from <= last)) continue;
      if (auto f = flow_of(*x.ref)) out.push_back(*f);
    }
  }
  return out;
}

const std::vector<ListingModel::Place>& ListingModel::places() const {
  Context& c = *ctx_;
  if (c.places) return *c.places;
  std::vector<Place> out;
  for (const program::Function& f : c.functions->all()) {
    if (f.symbol == nullptr) continue;
    out.push_back({f.external ? Place::Kind::External : Place::Kind::Function, c.symbols->shown_path(*f.symbol), f.entry});
  }
  for (const auto& [a, list] : c.symbols_at) {
    if (c.block_at(a) == nullptr) continue;
    for (const program::Symbol* s : list) {
      if (s->type == c.symbols->function_type) continue;
      out.push_back({Place::Kind::Label, c.symbols->shown_path(*s), a});
    }
  }
  for (const auto& [address, d] : c.code->data()) {
    const program::StringData sd = program::string_data(*c.program, *c.types, *c.settings, d);
    if (!sd.is_string || !sd.value) continue;
    // The text, as UTF-8, shortened for the list.
    std::string text;
    for (char32_t cp : *sd.value) {
      if (text.size() > 120) break;
      if (cp < 0x80) {
        text += cp < 0x20 ? ' ' : static_cast<char>(cp);
      } else if (cp < 0x800) {
        text += static_cast<char>(0xc0 | (cp >> 6));
        text += static_cast<char>(0x80 | (cp & 0x3f));
      } else if (cp < 0x10000) {
        text += static_cast<char>(0xe0 | (cp >> 12));
        text += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
        text += static_cast<char>(0x80 | (cp & 0x3f));
      } else {
        text += static_cast<char>(0xf0 | (cp >> 18));
        text += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
        text += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
        text += static_cast<char>(0x80 | (cp & 0x3f));
      }
    }
    if (!text.empty()) out.push_back({Place::Kind::String, std::move(text), d.address});
  }
  c.places = std::move(out);
  return *c.places;
}

std::string ListingModel::simplified(const std::string& name) const { return ctx_->simplify(name); }

std::optional<Address> ListingModel::seek(Seek what, Address from, bool forward) const {
  const Context& c = *ctx_;
  // Keyed sets: the first key past `from` either way.
  const auto in_map = [&](const auto& map) -> std::optional<Address> {
    if (forward) {
      auto it = map.upper_bound(from);
      while (it != map.end() && c.block_at(it->first) == nullptr) ++it;
      if (it != map.end()) return it->first;
      return std::nullopt;
    }
    auto it = map.lower_bound(from);
    while (it != map.begin()) {
      --it;
      if (c.block_at(it->first) != nullptr) return it->first;
    }
    return std::nullopt;
  };
  switch (what) {
    case Seek::Function: return in_map(c.functions->entries());
    case Seek::Bookmark: return in_map(c.bookmarks);
    case Seek::Label: {
      // A stored symbol or a referenced address (where Ghidra makes up a label).
      const auto a = in_map(c.symbols_at);
      const auto b = in_map(c.refs->levels());
      if (!a) return b;
      if (!b) return a;
      return forward ? std::min(*a, *b) : std::max(*a, *b);
    }
    default: break;
  }
  using K = CodeUnit::Kind;
  const auto unit_kind = [&](Address a) -> std::optional<K> {
    if (auto u = c.unit_containing(a)) return u->kind;
    return std::nullopt;
  };
  constexpr long kLimit = 1L << 22;  // code units walked at most
  const auto step = [&](Address a) { return forward ? step_after(a) : before(a); };
  if (what == Seek::NotInstruction || what == Seek::NotData || what == Seek::NotUndefined) {
    // Into the run at or after `from` (before it, going back), then past it.
    const K run = what == Seek::NotInstruction ? K::Instruction : what == Seek::NotData ? K::Data : K::Undefined;
    std::optional<Address> at = containing(from);
    long n = 0;
    while (at && unit_kind(*at) != run && n++ < kLimit) at = step(*at);
    while (at && unit_kind(*at) == run && n++ < kLimit) at = step(*at);
    if (!at || n >= kLimit) return std::nullopt;
    if (!forward) {
      if (const auto start = containing(*at)) at = start;
    }
    return at;
  }
  if (what == Seek::Unlabeled) {
    const auto labeled = [&](Address a) { return c.symbols_at.contains(a) || c.refs->levels().contains(a); };
    std::optional<Address> at = containing(from);
    long n = 0;
    while (at && !labeled(*at) && n++ < kLimit) at = step(*at);
    while (at && labeled(*at) && n++ < kLimit) at = step(*at);
    if (!at || n >= kLimit) return std::nullopt;
    return at;
  }
  if (what == Seek::OutsideFunction) {
    std::optional<Address> at = containing(from);
    for (long n = 0; at && n < kLimit; ++n) {
      at = step(*at);
      if (at && unit_kind(*at) == K::Instruction && c.functions->containing(*at) == nullptr) return at;
    }
    return std::nullopt;
  }
  // Runs of a kind of code unit: the start of the next (or previous) one not holding `from`.
  const K kind = what == Seek::Instruction ? K::Instruction : what == Seek::Data ? K::Data : K::Undefined;
  const auto kind_at = [&](Address a) -> std::optional<K> {
    if (auto u = c.unit_containing(a)) return u->kind;
    return std::nullopt;
  };
  // Walk code units from `from` (whole units, through every block), up to a limit.
  std::optional<Address> at = containing(from);
  if (!at) return std::nullopt;
  bool left_run = kind_at(*at) != kind;
  for (long n = 0; n < (1L << 22); ++n) {
    at = forward ? step_after(*at) : before(*at);
    if (!at) return std::nullopt;
    const bool is = kind_at(*at) == kind;
    if (!is) {
      left_run = true;
      continue;
    }
    if (!left_run) continue;
    if (forward) return at;
    // Backwards: the run's start.
    for (auto prev = before(*at); prev && kind_at(*prev) == kind; prev = before(*at)) at = prev;
    return at;
  }
  return std::nullopt;
}

std::vector<ListingModel::Mark> ListingModel::marks(Address first, Address last) const {
  const Context& c = *ctx_;
  std::vector<Mark> out;
  for (auto it = c.bookmarks.lower_bound(first); it != c.bookmarks.end() && it->first <= last; ++it) {
    out.push_back({it->first, it->second.type, it->second.category, it->second.comment});
  }
  return out;
}

std::vector<ListingModel::AddressType> ListingModel::overview(int buckets) const {
  const Context& c = *ctx_;
  std::vector<AddressType> out;
  const std::uint64_t size = index_size();
  if (buckets <= 0 || size == 0) return out;
  out.reserve(static_cast<std::size_t>(buckets));
  for (int i = 0; i < buckets; ++i) {
    const std::uint64_t index = static_cast<std::uint64_t>((static_cast<double>(i) + 0.5) * static_cast<double>(size) / buckets);
    const auto a = address_at(std::min(index, size - 1));
    if (!a) {
      out.push_back(AddressType::Undefined);
      continue;
    }
    const program::MemoryBlock* b = c.block_at(*a);
    if (b != nullptr && b->name == "EXTERNAL") {
      out.push_back(AddressType::External);
    } else if (b != nullptr && !b->initialized() && !b->mapped()) {
      out.push_back(AddressType::Uninitialized);
    } else if (c.function_containing(*a) != nullptr) {
      out.push_back(AddressType::Function);
    } else if (const CodeUnit* u = c.defined_containing(*a)) {
      out.push_back(u->is_instruction() ? AddressType::Instruction : AddressType::Data);
    } else {
      out.push_back(AddressType::Undefined);
    }
  }
  return out;
}

std::uint64_t ListingModel::index_size() const {
  const Context& c = *ctx_;
  if (view_->scope != nullptr) return view_->scope->size;
  return c.blocks.empty() ? 0 : c.block_index.back() + c.blocks.back()->length;
}

std::optional<std::uint64_t> ListingModel::index_of(Address a) const {
  const Context& c = *ctx_;
  if (const auto& s = view_->scope) {
    // Outside the scope: where the next of it starts, so scrolling stays near.
    auto it = std::ranges::upper_bound(s->ranges, a, {}, &program::AddressSet::Range::first);
    if (it == s->ranges.begin()) return s->ranges.empty() ? std::nullopt : std::optional<std::uint64_t>(0);
    const auto i = static_cast<std::size_t>(std::distance(s->ranges.begin(), it) - 1);
    const program::AddressSet::Range& r = s->ranges[i];
    if (r.first.space == a.space && !(r.last < a)) return s->starts[i] + (a.offset - r.first.offset);
    return i + 1 < s->ranges.size() ? s->starts[i + 1] : s->size - 1;
  }
  auto it = std::ranges::upper_bound(c.blocks, a, {}, [](const program::MemoryBlock* b) { return b->start; });
  if (it == c.blocks.begin()) return std::nullopt;
  const auto i = static_cast<std::size_t>(std::distance(c.blocks.begin(), it) - 1);
  const program::MemoryBlock* b = c.blocks[i];
  if (b->start.space != a.space || a.offset - b->start.offset >= b->length) return std::nullopt;
  return c.block_index[i] + (a.offset - b->start.offset);
}

std::optional<Address> ListingModel::address_at(std::uint64_t index) const {
  const Context& c = *ctx_;
  if (const auto& s = view_->scope) {
    auto it = std::ranges::upper_bound(s->starts, index);
    if (it == s->starts.begin()) return std::nullopt;
    const auto i = static_cast<std::size_t>(std::distance(s->starts.begin(), it) - 1);
    const program::AddressSet::Range& r = s->ranges[i];
    const std::uint64_t off = index - s->starts[i];
    if (off > r.last.offset - r.first.offset) return std::nullopt;
    return Address{r.first.space, r.first.offset + off};
  }
  auto it = std::ranges::upper_bound(c.block_index, index);
  if (it == c.block_index.begin()) return std::nullopt;
  const auto i = static_cast<std::size_t>(std::distance(c.block_index.begin(), it) - 1);
  const std::uint64_t off = index - c.block_index[i];
  if (off >= c.blocks[i]->length) return std::nullopt;
  return Address{c.blocks[i]->start.space, c.blocks[i]->start.offset + off};
}

std::optional<Layout> ListingModel::layout(Address a, bool gap) { return build(*view_, a, ctx_->config.formats, gap); }

std::optional<Layout> ListingModel::layout_with(Address a, const Formats& formats) { return build(*view_, a, formats, false); }

std::optional<Layout> ListingModel::build(const ViewState& view, Address a, const Formats& formats, bool gap) {
  Context& c = *ctx_;
  std::optional<CodeUnit> cu = c.unit_at(a);
  // Open data: the components starting here (with the composite's own row at its start).
  std::vector<DataComponent> components;
  const CodeUnit* top = c.defined_containing(a);
  if (top != nullptr && top->data != nullptr) components = c.open_data_at(view, *top, a);
  std::optional<program::Instruction> insn;
  if (cu && cu->is_instruction()) {
    if (auto r = c.instructions->get(*cu->stored)) insn = std::move(*r);
  }
  const program::Function* function = cu ? c.function_at_address(a) : nullptr;
  if (function == nullptr && cu && cu->data != nullptr) function = pointer_function(c, *cu->data);

  Layout out;
  out.address = a;
  out.index_size = cu ? cu->length : 1;
  int row = 0;
  const auto add = [&](Formats::Model model, const Proxy& proxy) {
    const auto& rows = formats[model].rows;
    for (std::size_t r = 0; r < rows.size(); ++r) {
      bool any = false;
      for (std::size_t column = 0; column < rows[r].fields.size(); ++column) {
        const FieldSpec& fs = rows[r].fields[column];
        if (!fs.enabled && !(fs.name == "PCode" && view.pcode_lines.contains(a))) continue;
        const Factory make = factory_for(model, fs.name);
        const bool spacer = fs.name == "Spacer" && !fs.text.empty();
        if (make == nullptr && !spacer) continue;
        Field f;
        f.format = model;
        f.format_row = static_cast<int>(r);
        f.format_column = static_cast<int>(column);
        f.name = fs.name;
        f.row = row;
        f.x = fs.x;
        f.width = fs.width;
        if (spacer) f.elements.emplace_back(fs.text, Style::Separator);
        if (proxy.variable != nullptr) f.variable = proxy.variable->symbol;
        f.is_return = proxy.is_return;
        if (proxy.kind == Proxy::Kind::OpenData && proxy.component != nullptr) {
          f.component_top = proxy.top;
          f.component_path = proxy.component->path;
        }
        if (spacer || make(c, proxy, f)) {
          out.fields.push_back(std::move(f));
          any = true;
        }
      }
      if (any) ++row;
    }
  };

  if (gap) {
    Proxy divider;
    divider.kind = Proxy::Kind::Address;
    divider.address = a;
    add(Formats::Divider, divider);
  }
  Proxy unit;
  if (cu) {
    unit.kind = Proxy::Kind::CodeUnit;
    unit.address = a;
    unit.cu = &*cu;
    unit.instruction = insn ? &*insn : nullptr;
    unit.top = a;
    unit.open = cu->data != nullptr && view.data_open(a, {});
    add(Formats::Plate, unit);
  }
  // isClosedFunctionAddress: the function here (or around here) is closed.
  const program::Function* around = function != nullptr ? function : c.function_containing(a);
  const bool closed = around != nullptr && !view.function_open(around->entry);
  if (function != nullptr) {
    Proxy fp;
    fp.kind = Proxy::Kind::Function;
    fp.address = a;
    fp.function = function;
    fp.open = !closed;
    add(Formats::Function, fp);
    if (!closed) {
      fp.kind = Proxy::Kind::Variable;
      fp.first = true;
      if (!view.function_variables_open(function->entry)) {
        fp.variables_open = false;  // ClosedVariableProxy: only the row that opens them
        add(Formats::Variable, fp);
      } else {
        // Variables are open by default: the return, the parameters, then the locals.
        std::vector<program::Variable> vars;
        vars.push_back(c.functions->return_value(*function));
        for (program::Variable& v : c.functions->parameters(*function)) vars.push_back(std::move(v));
        for (program::Variable& v : c.functions->local_variables(*function)) vars.push_back(std::move(v));
        for (std::size_t i = 0; i < vars.size(); ++i) {
          Proxy vp = fp;
          vp.variable = &vars[i];
          vp.is_return = i == 0;
          vp.first = i == 0;
          add(Formats::Variable, vp);
        }
      }
    }
  }
  if (cu) add(closed ? Formats::Divider : Formats::CodeUnit, unit);
  // The components starting here.
  std::vector<program::DefinedData> items;
  items.reserve(components.size());
  std::vector<CodeUnit> units;
  units.reserve(components.size());
  for (const DataComponent& d : components) {
    if (const std::optional<Formats::Model> format = c.data_format(d)) {
      items.push_back(d.defined());
      CodeUnit u;
      u.kind = d.type == 0 && !d.dynamic ? CodeUnit::Kind::Undefined : CodeUnit::Kind::Data;
      u.address = d.address;
      u.length = std::max(1, d.length);
      u.data = u.kind == CodeUnit::Kind::Data ? &items.back() : nullptr;
      units.push_back(u);
      Proxy dp;
      dp.kind = Proxy::Kind::OpenData;
      dp.address = a;
      dp.cu = &units.back();
      dp.component = &d;
      dp.top = top->address;
      dp.open = view.data_open(d.address, d.path);
      add(*format, dp);
    }
    out.index_size = std::max(1, d.length);
  }
  if (out.fields.empty()) {
    if (!cu) return std::nullopt;
    Field dummy;  // DummyFieldFactory: a code unit whose formats show nothing still has a line
    dummy.name = "Dummy";
    out.fields.push_back(std::move(dummy));
  }
  return out;
}

bool ListingModel::is_pcode_shown(Address a) const { return view_->pcode_lines.contains(a); }

void ListingModel::set_pcode_shown(Address a, bool shown) {
  if (shown) {
    view_->pcode_lines.insert(a);
  } else {
    view_->pcode_lines.erase(a);
  }
}

void Context::options_changed() {
  templates = template_options(config.options);
  if (markup) markup->set_format(operand_format(config.options));
}

void ListingModel::set_option(std::string_view name, std::string value) {
  ctx_->config.options.set(name, std::move(value));
  ctx_->options_changed();
}

bool ListingModel::set_option_state(std::string_view name, std::string_view entry, std::string_view value) {
  if (!ctx_->config.options.set_state(name, entry, value)) return false;
  ctx_->options_changed();
  return true;
}

const Formats& ListingModel::formats() const { return ctx_->config.formats; }

const program::ProgramContext& ListingModel::register_context() const { return *ctx_->registers; }

const program::ReferenceTable& ListingModel::references() const { return *ctx_->refs; }

std::vector<std::uint8_t> ListingModel::bytes(Address a, int size) const { return ctx_->bytes(a, size); }

const program::Function* ListingModel::referenced_function(Address a) const {
  if (const program::Function* f = function_at(a)) return f;
  if (defined_data_containing(a) == nullptr) return nullptr;
  const auto refs = ctx_->refs->from().find(a);
  if (refs == ctx_->refs->from().end()) return nullptr;
  for (const program::Reference& r : refs->second) {
    if (r.op == 0 && r.primary) return function_at(r.to);
  }
  return nullptr;
}

const std::map<Address, std::vector<const program::Symbol*>>& ListingModel::symbols_by_address() const { return ctx_->symbols_at; }

bool ListingModel::is_entry_point(Address a) const { return ctx_->entry_points.contains(a); }

std::optional<std::int64_t> ListingModel::stack_depth_change(Address a) const {
  const auto it = ctx_->stack_depth_changes.find(a);
  return it != ctx_->stack_depth_changes.end() ? std::optional(it->second) : std::nullopt;
}

std::optional<Address> ListingModel::next_instruction(Address a) const {
  const auto& all = ctx_->instructions->all();
  const auto it = all.upper_bound(a);
  return it != all.end() ? std::optional(it->first) : std::nullopt;
}

std::optional<Address> ListingModel::pointer_value(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->data == nullptr) return std::nullopt;
  const std::vector<std::uint8_t> bytes = ctx_->bytes(a, cu->length);
  if (static_cast<int>(bytes.size()) != cu->length || cu->length > 8) return std::nullopt;
  std::uint64_t value = 0;
  const bool big = ctx_->program->big_endian();
  for (std::size_t i = 0; i < bytes.size(); ++i) value |= std::uint64_t{bytes[big ? bytes.size() - 1 - i : i]} << (8 * i);
  return program::pointer_address(*ctx_->program, a, value, cu->length);
}

bool ListingModel::has_thunks(const program::Function& f) const {
  const std::vector<std::int64_t>* thunks = ctx_->symbols->thunks_to(f.symbol->id);
  if (thunks == nullptr) return false;
  return std::ranges::any_of(*thunks, [&](std::int64_t id) { return ctx_->functions->find(id) != nullptr; });
}

const program::Function* ListingModel::function_at(Address a) const {
  if (a.valid() && a.space->type == program::SpaceType::External) {
    auto it = ctx_->functions->external_entries().find(a);
    return it != ctx_->functions->external_entries().end() ? it->second : nullptr;
  }
  return ctx_->function_at_address(a);
}

const program::Symbol* ListingModel::primary_symbol(Address a) const { return ctx_->primary_symbol(a); }

bool ListingModel::has_dynamic_symbol(Address a) const { return ctx_->has_dynamic_symbol(a); }

std::string ListingModel::dynamic_name(Address a) const { return ctx_->markup->dynamic_name(a); }

std::optional<std::string> ListingModel::label_prefix(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->data == nullptr || cu->address != a) return std::nullopt;
  return ctx_->markup->label_prefix(*cu->data);
}

const program::DefinedData* ListingModel::defined_data_containing(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  return cu != nullptr ? cu->data : nullptr;
}

std::optional<Address> ListingModel::primary_call(Address a) const {
  auto it = ctx_->refs->from().find(a);
  if (it == ctx_->refs->from().end()) return std::nullopt;
  for (const program::Reference& r : it->second) {
    if (r.primary && ctx_->kind(r.type).call) return r.to;
  }
  return std::nullopt;
}

bool ListingModel::written_to(Address a) const {
  int seen = 0;
  for (const XRef& x : ctx_->xrefs_to(a, false)) {
    if (x.ref != nullptr && ctx_->kind(x.ref->type).write) return true;
    if (++seen >= 100) break;
  }
  return false;
}

const Formats& ListingModel::default_formats() const { return ctx_->default_formats; }

void ListingModel::set_formats(Formats formats) {
  // A laid-out field's name is a view into these, and another window may still be holding one.
  ctx_->old_formats.push_back(std::move(ctx_->config.formats));
  ctx_->config.formats = std::move(formats);
}

void ListingModel::set_field_enabled(std::string_view field, bool enabled) {
  for (FormatModel& m : ctx_->config.formats.models) {
    for (RowSpec& row : m.rows) {
      for (FieldSpec& fs : row.fields) {
        if (fs.name == field) fs.enabled = enabled;
      }
    }
  }
}

bool ListingModel::field_enabled(std::string_view field) const {
  for (const FormatModel& m : ctx_->config.formats.models) {
    for (const RowSpec& row : m.rows) {
      for (const FieldSpec& fs : row.fields) {
        if (fs.name == field && fs.enabled) return true;
      }
    }
  }
  return false;
}

std::vector<Element> ListingModel::pcode(Address a, bool overrides, bool raw) {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->address != a || !cu->is_instruction()) return {};
  auto ops = ctx_->instructions->pcode(*cu->stored, overrides);
  if (!ops) return {Element("<" + ops.error().message + ">", Style::Error)};
  if (overrides) {
    override_pcode(*ctx_->instructions, *cu->stored, *ops, ctx_->instructions->parsed_length(*cu->stored));
  }
  return format_pcode(*ctx_->program, *ops, ctx_->instructions->user_op_names(), raw, 0);
}

Result<std::vector<lang::PcodeOpData>> ListingModel::pcode_ops(Address a, bool overrides) {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->address != a || !cu->is_instruction()) return fail(Errc::NotFound, "no instruction there");
  auto ops = ctx_->instructions->pcode(*cu->stored, overrides);
  if (ops && overrides) {
    override_pcode(*ctx_->instructions, *cu->stored, *ops, ctx_->instructions->parsed_length(*cu->stored));
  }
  return ops;
}

namespace {

std::string name_of_ref_type(const Context& c, int type) {
  // Stored as a byte: INVALID's -2 reads back as 254.
  const int as_byte = static_cast<std::int8_t>(static_cast<std::uint8_t>(type));
  for (const compat::IdEntry& e : c.program->profile().ref_types) {
    if (e.id == type || e.id == as_byte) return std::string(e.name);
  }
  return std::to_string(type);
}

}  // namespace

// InstructionPcodeOverride, and what PcodeEmit does with it.
void ListingModel::override_pcode(program::InstructionReader& reader, const program::InstructionReader::Stored& s, std::vector<lang::PcodeOpData>& ops, int fall) const {
  constexpr int kBranch = 4, kCbranch = 5, kCall = 7, kCallInd = 8, kCallOther = 9;
  constexpr int kFallThroughOverride = 0x01;
  const Context& c = *ctx_;
  const Address at = s.address;
  std::optional<Address> primary_call, fall_reference;
  std::vector<std::pair<std::string, Address>> overriding;
  const auto& from = references().from();
  if (const auto refs = from.find(at); refs != from.end()) {
    for (const program::Reference& ref : refs->second) {
      const std::string type = name_of_ref_type(c, ref.type);
      if (type == "FALL_THROUGH") fall_reference = ref.to;
      if (!ref.primary || !ref.to.space->is_memory()) continue;
      if (type.ends_with("_OVERRIDE_UNCONDITIONAL") || type.starts_with("CALLOTHER_OVERRIDE_")) {
        overriding.emplace_back(type, ref.to);
      } else if (program::flow_type_info(type).call && !primary_call) {
        primary_call = ref.to;
      }
    }
  }
  // getOverridingReference: only one of a type counts.
  const auto overriding_reference = [&](std::string_view type) -> std::optional<Address> {
    std::optional<Address> found;
    for (const auto& [name, to] : overriding) {
      if (name != type) continue;
      if (found) return std::nullopt;
      found = to;
    }
    return found;
  };
  // getFallThrough, then getFallThroughOverride.
  const auto facts = reader.flow_facts(s);
  const std::string flow = program::modified_flow_type(facts ? (*facts)->flow_type : std::string("FALL_THROUGH"), (s.flags & 0x0e) >> 1);
  const Address default_fall{at.space, at.offset + static_cast<std::uint64_t>(fall)};
  std::optional<Address> falls_to;
  if ((s.flags & kFallThroughOverride) != 0) {
    falls_to = fall_reference;
  } else if (program::flow_type_info(flow).fall) {
    falls_to = default_fall;
  }
  std::optional<Address> fall_override;
  if (falls_to && (((s.flags & 0x70) != 0) || *falls_to != default_fall)) fall_override = falls_to;
  const auto aim = [](lang::PcodeVarnode& dest, Address to) {
    dest.space = to.space->name;
    dest.offset = to.offset;
    dest.size = (to.space->bits + 7) / 8;
  };
  bool call_applied = false, callother_applied = false, jump_applied = false;
  for (lang::PcodeOpData& op : ops) {
    const auto become = [&](int code) {
      op.code = code;
      op.opcode = lang::pcode_op_name(code);
    };
    if (op.inputs.empty()) continue;
    lang::PcodeVarnode& dest = op.inputs.front();
    if (op.code == kCallInd && !call_applied) {
      if (const auto to = overriding_reference("CALL_OVERRIDE_UNCONDITIONAL")) {
        aim(dest, *to);
        call_applied = true;
        become(kCall);
        continue;
      }
    }
    if (op.code == kCallOther && !callother_applied) {
      if (const auto to = overriding_reference("CALLOTHER_OVERRIDE_CALL")) {
        aim(dest, *to);
        callother_applied = true;
        become(kCall);
        op.inputs.resize(1);  // PcodeEmitPacked: only where it calls
        continue;
      }
      if (const auto to = overriding_reference("CALLOTHER_OVERRIDE_JUMP")) {
        aim(dest, *to);
        callother_applied = true;
        become(kBranch);
        continue;
      }
    }
    if (op.code == kCall && !call_applied) {
      const program::AddressSpace* space = c.program->addresses().find(dest.space);
      const program::Function* callee = space != nullptr ? function_at({space, dest.offset}) : nullptr;
      if (callee == nullptr || !callee->call_fixup) {
        std::optional<Address> to = primary_call;
        const bool by_reference = !to;
        if (by_reference) to = overriding_reference("CALL_OVERRIDE_UNCONDITIONAL");
        if (to && (by_reference || dest.space != to->space->name || dest.offset != to->offset)) {
          aim(dest, *to);
          call_applied = true;
          continue;
        }
      }
    }
    if (op.code != kBranch && op.code != kCbranch) continue;
    if (dest.space == "const") continue;
    if (fall_override && dest.offset == default_fall.offset) {
      aim(dest, *fall_override);
      continue;
    }
    if (!jump_applied) {
      if (const auto to = overriding_reference("JUMP_OVERRIDE_UNCONDITIONAL")) {
        aim(dest, *to);
        jump_applied = true;
        become(kBranch);
      }
    }
  }
  // resolveFinalFallthrough.
  if (fall_override && !(facts && (*facts)->in_delay_slot)) {
    lang::PcodeOpData branch;
    branch.code = kBranch;
    branch.opcode = lang::pcode_op_name(kBranch);
    lang::PcodeVarnode dest;
    aim(dest, *fall_override);
    branch.inputs.push_back(std::move(dest));
    ops.push_back(std::move(branch));
  }
}

std::vector<Element> ListingModel::format_ops(std::span<const lang::PcodeOpData> ops, bool raw) {
  return format_pcode(*ctx_->program, ops, ctx_->instructions->user_op_names(), raw, 0);
}

program::InstructionReader& ListingModel::instruction_reader() { return *ctx_->instructions; }

const program::InstructionReader& ListingModel::instruction_reader() const { return *ctx_->instructions; }

std::optional<ListingModel::DefinedUnit> ListingModel::defined_unit(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr) return std::nullopt;
  return DefinedUnit{cu->address, cu->end(), cu->is_instruction()};
}

std::optional<Address> ListingModel::primitive_at(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->data == nullptr) return std::nullopt;
  DataComponent data = ctx_->item(*cu->data);
  // getComponentContaining: a structure's first component with a length, an unpacked one's
  // filler byte, an array's element; nothing for a union.
  while (!ctx_->is_union(data.type)) {
    std::vector<DataComponent> holding = ctx_->components_containing(data, a.offset - data.address.offset);
    const auto it = std::ranges::find_if(holding, [](const DataComponent& d) { return d.length > 0; });
    if (it == holding.end()) break;
    data = std::move(*it);
  }
  return data.address;
}

std::optional<std::pair<Address, std::vector<int>>> ListingModel::primitive_path_at(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->data == nullptr) return std::nullopt;
  DataComponent data = ctx_->item(*cu->data);
  while (!ctx_->is_union(data.type)) {
    std::vector<DataComponent> holding = ctx_->components_containing(data, a.offset - data.address.offset);
    const auto it = std::ranges::find_if(holding, [](const DataComponent& d) { return d.length > 0; });
    if (it == holding.end()) break;
    data = std::move(*it);
  }
  return std::pair{cu->address, data.path};
}

program::DefinedData ListingModel::defined_data_of(const DataUnit& unit) {
  program::DefinedData d;
  d.address = unit.address;
  d.type = unit.type;
  d.length = unit.length;
  if (unit.settings_address != unit.address) d.settings_at = unit.settings_address;
  d.component_key = unit.component_key;
  return d;
}

std::optional<ListingModel::DataUnit> ListingModel::data_unit(Address top, const std::vector<int>& path) const {
  const CodeUnit* cu = ctx_->defined_containing(top);
  if (cu == nullptr || cu->data == nullptr || cu->address != top) return std::nullopt;
  std::vector<DataComponent> levels{ctx_->item(*cu->data)};
  const program::DataTypeManager& types = *ctx_->types;
  for (const int index : path) {
    auto next = ctx_->component(levels.back(), index);
    if (!next) return std::nullopt;
    levels.push_back(std::move(*next));
  }
  const auto kind_of = [&](std::int64_t type) {
    const program::DataTypeRecord* t = types.find(type);
    return t != nullptr ? t->kind : program::TypeKind::Builtin;
  };
  DataUnit out;
  const DataComponent& d = levels.back();
  out.address = d.address;
  out.type = d.type;
  out.length = d.length;
  out.component_key = d.component_key;
  // Each parent that's an array (its own type, not one under a typedef) moves it out.
  out.settings_address = d.address;
  for (std::size_t i = levels.size() - 1; i-- > 0;) {
    if (kind_of(levels[i].type) != program::TypeKind::Array) break;
    out.settings_address = levels[i].address;
  }
  if (levels.size() >= 2) {
    const std::int64_t parent = types.typedef_base(levels[levels.size() - 2].type);
    if (kind_of(parent) == program::TypeKind::Composite) {
      out.parent_composite = parent;
      out.ordinal = path.back();
    }
  }
  return out;
}

std::optional<std::string> ListingModel::component_comment_at(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->data == nullptr) return std::nullopt;
  DataComponent data = ctx_->item(*cu->data);
  const bool whole = cu->address == a;
  std::optional<std::string> comment;
  while (!ctx_->is_union(data.type)) {
    std::vector<DataComponent> holding = ctx_->components_containing(data, a.offset - data.address.offset);
    const auto it = std::ranges::find_if(holding, [](const DataComponent& d) { return d.length > 0; });
    if (it == holding.end()) break;
    data = std::move(*it);
    if (data.comment || !whole) comment = data.comment;
  }
  return comment;
}

std::optional<Address> ListingModel::instruction_over(Address a) const {
  const auto& all = ctx_->instructions->all();
  auto it = all.upper_bound(a);
  if (it == all.begin()) return std::nullopt;
  --it;
  if (it->first.space != a.space) return std::nullopt;
  const auto length = static_cast<std::uint64_t>(ctx_->instructions->parsed_length(it->second));
  return a.offset - it->first.offset < length ? std::optional(it->first) : std::nullopt;
}

std::vector<ListingModel::DefinedUnit> ListingModel::defined_units(Address first, Address last) const {
  std::vector<DefinedUnit> out;
  const auto& units = ctx_->code->all();
  for (auto it = units.lower_bound(first); it != units.end() && it->first <= last; ++it) {
    out.push_back({it->first, it->second.end(), it->second.is_instruction()});
  }
  return out;
}

const std::map<Address, program::CodeUnit>& ListingModel::code_units() const { return ctx_->code->all(); }

std::optional<std::pair<Address, int>> ListingModel::data_before(Address a, const std::function<bool(const DefinedUnit&)>& going) const {
  const auto& units = ctx_->code->all();
  const auto& data = ctx_->code->data();
  const auto unit_of = [&](const auto& it) { return DefinedUnit{it->first, it->second.end(), it->second.is_instruction()}; };
  for (auto it = data.lower_bound(a); it != data.begin();) {
    --it;
    if (it->first.space != a.space) return std::nullopt;
    const auto at = units.find(it->first);
    if (at == units.end() || (going && going(unit_of(at)))) continue;
    std::optional<Address> next;
    for (auto u = std::next(at); u != units.end(); ++u) {
      if (going && going(unit_of(u))) continue;
      next = u->first;
      break;
    }
    return std::pair{it->first, program::defined_data_length(program(), types(), it->first, it->second.type, ctx_->code->stored_length(it->first), next)};
  }
  return std::nullopt;
}

std::optional<std::string> ListingModel::flow_type_at(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->address != a || !cu->is_instruction()) return std::nullopt;
  auto instruction = ctx_->instructions->view(*cu->stored);
  if (!instruction) return std::nullopt;
  return (*instruction)->flow_type();
}

const std::vector<program::ColorRange>& ListingModel::color_ranges() const { return ctx_->colors; }

std::optional<std::int32_t> ListingModel::background_color(Address a) const {
  const std::vector<program::ColorRange>& colors = ctx_->colors;
  auto it = std::ranges::upper_bound(colors, a, {}, &program::ColorRange::first);
  if (it == colors.begin()) return std::nullopt;
  --it;
  return it->first.space == a.space && a.offset <= it->last.offset ? std::optional(it->rgba) : std::nullopt;
}

std::optional<std::string> ListingModel::data_type_at(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->address != a || cu->data == nullptr) return std::nullopt;
  return ctx_->types->name(cu->data->type);
}

std::optional<std::string> ListingModel::data_type_path_at(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->address != a || cu->data == nullptr) return std::nullopt;
  return ctx_->types->path(cu->data->type);
}

std::optional<std::int64_t> ListingModel::data_type_id_at(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->address != a || cu->data == nullptr) return std::nullopt;
  return cu->data->type;
}

bool ListingModel::in_delay_slot(Address a) {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || !cu->is_instruction()) return false;
  const auto facts = ctx_->instructions->flow_facts(*cu->stored);
  return facts && (*facts)->in_delay_slot;
}

bool ListingModel::has_delay_slots(Address a) {
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || !cu->is_instruction()) return false;
  const auto facts = ctx_->instructions->flow_facts(*cu->stored);
  return facts && (*facts)->delay_slot_bytes > 0;
}

std::vector<ListingModel::ScalarOperand> ListingModel::scalar_operands(Address a) const {
  std::vector<ScalarOperand> out;
  const CodeUnit* cu = ctx_->defined_containing(a);
  if (cu == nullptr || cu->address != a || !cu->is_instruction()) return out;
  auto instruction = ctx_->instructions->get(*cu->stored);
  if (!instruction) return out;
  for (std::size_t op = 0; op < instruction->operands.size(); ++op) {
    for (const program::OpObject& object : instruction->operands[op]) {
      if (object.kind == program::OpObject::Kind::Scalar) out.push_back({static_cast<int>(op), object.scalar.get(), object.scalar.bits, object.scalar.is_signed});
    }
  }
  return out;
}

const lang::SleighDisassembler& ListingModel::sleigh() const { return ctx_->instructions->sleigh(); }

const std::vector<std::string>& ListingModel::user_op_names() const { return ctx_->instructions->user_op_names(); }

int ListingModel::instruction_length(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  return cu != nullptr && cu->is_instruction() ? ctx_->instructions->length(*cu->stored) : 0;
}

const program::Program& ListingModel::program() const { return *ctx_->program; }
const program::SymbolTable& ListingModel::symbols() const { return *ctx_->symbols; }
const program::ProvenanceRecords& ListingModel::provenance_records() const { return *ctx_->records; }
const program::FunctionManager& ListingModel::functions() const { return *ctx_->functions; }
const program::DataTypeManager& ListingModel::types() const { return *ctx_->types; }
const program::DataSettings& ListingModel::data_settings() const { return *ctx_->settings; }
const program::GuidNames* ListingModel::guids() const { return ctx_->config.guids; }
const std::map<program::Address, program::DefinedData>& ListingModel::defined_data() const { return ctx_->code->data(); }

const program::Function* ListingModel::function_containing(Address a) const { return ctx_->function_containing(a); }

std::string ListingModel::signature(const program::Function& f) const { return ctx_->prototype_string(f, false); }

std::uint64_t ListingModel::body_size(const program::Function& f) {
  std::uint64_t n = 0;
  for (const auto& [first, last] : f.body) n += last.offset - first.offset + 1;
  return n;
}

std::vector<Address> ListingModel::entry_points() const {
  std::vector<Address> out;
  for (const auto& [a, n] : ctx_->entry_points) out.push_back(a);
  return out;
}

int ListingModel::reference_count(Address a) const { return ctx_->xref_count(a); }

std::string ListingModel::ref_type_name(int type) const { return name_of_ref_type(*ctx_, type); }

std::vector<ListingModel::Xref> ListingModel::references_to(Address a) const {
  const Context& c = *ctx_;
  std::vector<Xref> out;
  const CodeUnit* cu = c.defined_containing(a);
  const Address start = cu != nullptr ? cu->address : a;
  const Address end = cu != nullptr ? cu->end() : a;
  for (auto it = c.refs_to().lower_bound(start); it != c.refs_to().end() && it->first <= end; ++it) {
    for (const XRef& x : it->second) {
      Xref r;
      r.from = x.from;
      r.to = it->first;
      r.offcut = it->first != start;
      if (x.ref != nullptr) {
        r.type = name_of_ref_type(c, x.ref->type);
        r.op = x.ref->op;
        r.primary = x.ref->primary;
      } else {
        // addExternalEntryPointRef's is RefType.EXTERNAL_REF, a data reference.
        r.type = x.entry ? "EXTERNAL_REF" : "THUNK";
      }
      out.push_back(std::move(r));
    }
  }
  // The direct ones first, as the XRef field shows them.
  std::ranges::stable_partition(out, [](const Xref& r) { return !r.offcut; });
  return out;
}

std::vector<ListingModel::Xref> ListingModel::references_from(Address a) const {
  const Context& c = *ctx_;
  std::vector<Xref> out;
  const CodeUnit* cu = c.defined_containing(a);
  const Address start = cu != nullptr ? cu->address : a;
  const Address end = cu != nullptr ? cu->end() : a;
  for (auto it = c.refs->from().lower_bound(start); it != c.refs->from().end() && it->first <= end; ++it) {
    for (const program::Reference& ref : it->second) {
      out.push_back({ref.from, ref.to, name_of_ref_type(c, ref.type), ref.op, ref.primary, false});
    }
  }
  std::ranges::stable_sort(out, [](const Xref& x, const Xref& y) { return x.op < y.op; });
  return out;
}

bool ListingModel::is_instruction(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  return cu != nullptr && cu->address == a && cu->is_instruction();
}

bool ListingModel::is_data(Address a) const {
  const CodeUnit* cu = ctx_->defined_containing(a);
  return cu != nullptr && !cu->is_instruction();
}

std::string ListingModel::code_unit_text(Address a) {
  std::optional<Layout> l = build(kUnfolded, a, ctx_->default_formats, false);
  if (!l) return {};
  std::string mnemonic, operands;
  for (const Field& f : l->fields) {
    if (f.name == "Mnemonic" && mnemonic.empty()) mnemonic = f.text();
    if (f.name == "Operands" && operands.empty()) operands = f.text();
  }
  if (operands.empty()) return mnemonic;
  return mnemonic + " " + operands;
}

std::string ListingModel::field_text(Address a, std::string_view field) {
  std::optional<Layout> l = build(kUnfolded, a, ctx_->default_formats, false);
  if (!l) return {};
  for (const Field& f : l->fields) {
    if (f.name == field) return f.text();
  }
  return {};
}

}  // namespace geryon::listing
