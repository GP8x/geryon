// Comments: PlateFieldFactory, PreCommentFieldFactory, PostCommentFieldFactory,
// EolCommentFieldFactory (with EolComments' automatic comments), MemoryBlockStartFieldFactory.

#include <algorithm>
#include <set>

#include "fields.hh"

namespace geryon::listing {

namespace {

using program::Address;
using program::TypeKind;

bool is_code_unit(const Proxy& p) { return (p.kind == Proxy::Kind::CodeUnit || p.kind == Proxy::Kind::OpenData) && p.cu != nullptr; }

bool is_blank(const std::string& s) { return s.find_first_not_of(" \t\n\r\f\v") == std::string::npos; }

bool has_components(const Context& c, const CodeUnit& cu) {
  if (cu.data == nullptr) return false;
  const program::DataTypeRecord* t = c.types->find(c.types->typedef_base(cu.data->type));
  if (t == nullptr) return false;
  return (t->kind == TypeKind::Array && t->count > 0) || (t->kind == TypeKind::Composite && t->num_components > 0);
}

bool is_pointer(const Context& c, const program::DefinedData& d) {
  const program::DataTypeRecord* t = c.types->find(c.types->typedef_base(d.type));
  return t != nullptr && (t->kind == TypeKind::Pointer || (t->builtin != nullptr && t->builtin->kind == "pointer"));
}

/// CodeUnit.getLabel: a primary symbol, stored or dynamic.
bool has_label(const Context& c, Address a) { return c.primary_symbol(a) != nullptr || c.has_dynamic_symbol(a); }

/// Address.toString(); with `force_space`, toString(true): the space name always.
std::string address_text(const Context& c, Address a, bool force_space = false) {
  std::optional<std::uint32_t> seg;
  if (a.space->segmented) {
    if (const program::MemoryBlock* b = c.block_at(a)) seg = b->segment;
  }
  if (force_space && !a.space->show_name) {
    return a.space->name + (a.space->is_overlay() ? "::" : ":") + program::ghidra_address_string(a, seg, false);
  }
  return program::ghidra_address_string(a, seg, true);
}

/// DataDB.getComment(EOL): a composite keeps its comment on its first component, which
/// shows its definition's comment when it has none of its own.
std::optional<std::string> data_eol(const Context& c, Address a, std::int64_t type, int depth) {
  const program::DataTypeRecord* t = depth < 32 ? c.types->find(c.types->typedef_base(type)) : nullptr;
  if (t != nullptr && t->kind == TypeKind::Composite && !t->is_union && t->num_components > 0) {
    // getComponentContaining(0): the first component holding offset 0 (or a filler byte).
    for (const program::TypeComponent& comp : t->components) {
      if (comp.length <= 0 || comp.offset != 0) continue;
      auto cmt = data_eol(c, a, comp.type, depth + 1);
      if (!cmt && comp.comment) cmt = comp.comment;
      return cmt;
    }
  } else if (t != nullptr && t->kind == TypeKind::Array && t->count > 0) {
    return data_eol(c, a, t->target, depth + 1);
  }
  auto it = c.comments.find(a);
  if (it == c.comments.end()) return std::nullopt;
  const std::optional<std::string_view> text = it->second[Context::Eol];
  return text ? std::optional<std::string>(*text) : std::nullopt;
}

/// Instruction.hasFallthrough: an overridden fall-through's stored destination, else the flow type's.
bool has_fallthrough(const Context& c, const program::Instruction& in) {
  if (in.fallthrough_overridden()) {
    const int ft = compat::Profile::lookup(c.program->profile().ref_types, "FALL_THROUGH").value_or(0);
    if (auto it = c.refs->from().find(in.address); it != c.refs->from().end()) {
      return std::ranges::any_of(it->second, [&](const program::Reference& r) { return r.type == ft; });
    }
    return false;
  }
  return program::flow_type_info(in.flow_type()).fall;
}

// --- PlateFieldFactory -----------------------------------------------------------------------

/// getNumberBlankLines.
int plate_blank_lines(const Context& c, const CodeUnit& cu, bool has_plate) {
  const Options& o = c.config.options;
  if (c.function_at_address(cu.address) != nullptr) {
    if (const int n = o.integer("Format Code.Lines Before Functions", 0); n != 0) return n;
  }
  if (has_plate) {
    if (const int n = o.integer("Format Code.Lines Before Plates", 0); n != 0) return n;
  }
  if (has_label(c, cu.address)) return o.integer("Format Code.Lines Before Labels", 1);
  return 0;
}

/// getDefaultComment: the plate Ghidra shows without a comment. `component`: an open
/// composite's component, which the composite (data) always precedes.
std::optional<std::string> default_plate(Context& c, const CodeUnit& cu, bool component) {
  const Options& o = c.config.options;
  const bool functions = o.boolean("Format Code.Show Function Plates", true);
  if (functions) {
    if (const program::Function* f = c.function_at_address(cu.address)) return f->thunked ? "THUNK FUNCTION" : "FUNCTION";
  }
  if (o.boolean("Format Code.Show External Entry Plates", false) && c.entry_points.contains(cu.address)) return "EXTERNAL ENTRY";
  if (o.boolean("Format Code.Show Subroutine Plates", true)) {
    // hasCallReferences: among the first references to the address.
    int count = 0;
    for (const XRef& x : c.xrefs_to(cu.address, false)) {
      if (++count >= 10) break;
      if (x.ref == nullptr) continue;
      const auto it = std::ranges::find_if(c.program->profile().ref_types, [&](const auto& e) { return e.id == x.ref->type; });
      if (it != c.program->profile().ref_types.end() && (it->name == "CONDITIONAL_CALL" || it->name == "UNCONDITIONAL_CALL")) {
        return "SUBROUTINE";
      }
    }
  }
  if (o.boolean("Format Code.Show Transition Plates", false) && !component) {
    // getPreviousCodeUnit: what holds the byte before, undefined data too.
    std::optional<CodeUnit> prev;
    if (cu.address.offset > 0) prev = c.unit_containing(Address{cu.address.space, cu.address.offset - 1});
    const auto instruction = [&](const CodeUnit& u) -> std::optional<program::Instruction> {
      if (!u.is_instruction() || u.stored == nullptr) return std::nullopt;
      auto in = c.instructions->get(*u.stored);
      if (!in) return std::nullopt;
      return std::move(*in);
    };
    if (cu.is_instruction()) {
      // isDeadCode: nothing falls into it or refers to it, and it isn't in a delay slot.
      const auto self = instruction(cu);
      const auto before = prev ? instruction(*prev) : std::nullopt;
      const bool falled_to = before && has_fallthrough(c, *before);
      if (!falled_to && !c.refs->levels().contains(cu.address) && !(self && self->in_delay_slot)) return "DEAD";
      // isTransitionCode: an instruction after something else.
      if (!(prev && prev->is_instruction())) return "  ";
    } else if (!(prev && !prev->is_instruction())) {
      return "  ";  // data after an instruction
    }
  }
  if (functions && cu.data != nullptr && is_pointer(c, *cu.data)) {
    auto it = c.refs->from().find(cu.address);
    if (it != c.refs->from().end()) {
      for (const program::Reference& r : it->second) {
        if (r.op != 0 || !r.primary) continue;
        const program::Symbol* s = nullptr;
        if (auto at = c.symbols_at.find(r.to); at != c.symbols_at.end()) s = c.primary_symbol(r.to);
        if (s == nullptr && r.to.valid() && r.to.space->type == program::SpaceType::External) {
          for (const program::Symbol& x : c.symbols->all()) {
            if (x.address == r.to && c.symbols->primary(x)) s = &x;
          }
        }
        if (s != nullptr && s->type == c.symbols->function_type) {
          const bool external = c.symbols->external(*s);
          if (external && o.boolean("Function Pointers.Display External Function Pointer Header", true)) {
            return "POINTER to EXTERNAL FUNCTION";
          }
          if (!external && o.boolean("Function Pointers.Display Non-External Function Pointer Header", false)) {
            return "POINTER to FUNCTION";
          }
        }
      }
    }
  }
  return std::nullopt;
}

}  // namespace

bool plate_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  // isNestedDataAtSameAddressAsParent: a first component's plate is its parent's.
  if (p.component != nullptr && p.component->path.back() == 0) return false;
  const CodeUnit& cu = *p.cu;
  const std::vector<std::string> comments = c.comment_lines(cu.address, Context::Plate);
  const std::vector<std::string> offcuts = c.offcut_comments(cu, Context::Plate);
  // getCommentText: every line, joined with '\n'.
  std::string text;
  bool first = true;
  for (const auto* list : {&comments, &offcuts}) {
    for (const std::string& line : *list) {
      if (!first) text += '\n';
      text += comment_element(c, line, Style::CommentPlate).text();  // getDisplayString
      first = false;
    }
  }
  const auto blank_lines = [&](int n) {
    for (int i = 0; i < n; ++i) f.elements.emplace_back("", Style::CommentPlate);
  };
  const auto row = [&](std::string s, Element::Role role, Style st) {
    Element e(std::move(s), st);
    e.role = role;
    f.elements.push_back(std::move(e));
  };
  if (is_blank(text)) {
    blank_lines(plate_blank_lines(c, cu, true));
    if (auto def = default_plate(c, cu, p.component != nullptr)) {
      row("", Element::Role::PlateBorder, Style::CommentPlate);
      row(*def, Element::Role::PlateRowCentered, Style::CommentPlate);
      row("", Element::Role::PlateBorder, Style::CommentPlate);
    }
  } else {
    blank_lines(plate_blank_lines(c, cu, true));
    row("", Element::Role::PlateBorder, Style::CommentPlate);
    const program::Provenance mark = c.comment_provenance(cu.address, Context::Plate);
    for (const std::string& line : comments) {
      Element e = comment_element(c, line, Style::CommentPlate);
      e.role = Element::Role::PlateRow;
      for (Run& r : e.runs) r.mark = mark;
      f.elements.push_back(std::move(e));
    }
    for (const std::string& line : offcuts) row(line, Element::Role::PlateRow, Style::Comment);
    row("", Element::Role::PlateBorder, Style::CommentPlate);
  }
  if (f.elements.empty()) return false;
  // Enable Word Wrapping: a comment's rows wrap inside the plate (the view's to do).
  f.flow = c.config.options.boolean("Plate Comments Field.Enable Word Wrapping", false) ? Field::Flow::Wrapped : Field::Flow::Lines;
  f.recorded_text = std::move(text);
  return true;
}

// --- PreCommentFieldFactory and PostCommentFieldFactory --------------------------------------

namespace {

void comment_lines(const Context& c, Field& f, const std::vector<std::string>& autos, const std::vector<std::string>& comments,
                   const std::vector<std::string>& offcuts, Style style, program::Provenance mark = program::Provenance::Default) {
  for (const std::string& s : autos) f.elements.emplace_back(s, Style::CommentAuto);
  for (const std::string& s : comments) {
    Element e = comment_element(c, s, style);
    for (Run& r : e.runs) r.mark = mark;  // an AI's comment shows as AI work does
    f.elements.push_back(std::move(e));
  }
  for (const std::string& s : offcuts) f.elements.emplace_back(s, Style::Comment);
}

/// getAutoPostComment: notes on an instruction's overrides, newest first as Ghidra adds
/// them (flow override, then length override, then fallthrough).
std::vector<std::string> auto_post_comment(const Context& c, const program::Instruction& in) {
  std::vector<std::string> out;
  const bool length_override = in.length != in.proto_length;
  if (in.flow_override() != 0) {
    out.push_back("-- Flow Override: " + std::string(program::flow_override_name(in.flow_override())) + " (" + in.flow_type() + ")");
  }
  if (length_override) {
    out.push_back("-- Length Override: " + std::to_string(in.length) + " (actual length is " + std::to_string(in.proto_length) + ")");
  }
  if (length_override || in.fallthrough_overridden()) {
    // getFallThrough: the overriding reference's destination, else the next address when
    // the flow falls through.
    std::optional<Address> to;
    if (in.fallthrough_overridden()) {
      if (auto it = c.refs->from().find(in.address); it != c.refs->from().end()) {
        const int ft = compat::Profile::lookup(c.program->profile().ref_types, "FALL_THROUGH").value_or(0);
        for (const program::Reference& r : it->second) {
          if (r.type == ft) to = r.to;
        }
      }
    } else if (program::flow_type_info(in.flow_type()).fall) {
      to = Address{in.address.space, in.address.offset + static_cast<std::uint64_t>(in.length)};
    }
    out.push_back(std::string("-- Fallthrough") + (in.fallthrough_overridden() ? " Override" : "") + ": " +
                  (to ? address_text(c, *to) : std::string("NO-FALLTHROUGH")));
  }
  return out;
}

/// For an instruction in a delay slot: the instruction whose slot it is, and whether this
/// is its last delay slot.
std::optional<std::pair<program::Instruction, bool>> delay_slot_parent(Context& c, const CodeUnit& cu) {
  const auto at = [&](const CodeUnit& u) -> std::optional<program::Instruction> {
    if (!u.is_instruction()) return std::nullopt;
    auto in = c.instructions->get(*u.stored);
    if (!in) return std::nullopt;
    return std::move(*in);
  };
  auto self = at(cu);
  if (!self || !self->in_delay_slot) return std::nullopt;
  const auto& units = c.code->all();
  auto it = units.lower_bound(cu.address);
  int position = 0;
  while (it != units.begin()) {
    --it;
    ++position;
    auto prev = at(it->second);
    if (!prev) return std::nullopt;
    if (prev->in_delay_slot) continue;
    // getDelaySlotDepth: how many instructions its delay slot bytes hold.
    int depth = 0, bytes = 0;
    for (auto next = std::next(it); next != units.end() && bytes < prev->delay_slot_bytes; ++next) {
      auto d = at(next->second);
      if (!d || !d->in_delay_slot) break;
      ++depth;
      bytes += d->length;
    }
    return std::pair{std::move(*prev), depth == position};
  }
  return std::nullopt;
}

}  // namespace

namespace {

/// getPreceedingComponentAutoComment: a structure (or dynamic type) just before the data
/// whose trailing zero-length component sits at its address.
std::optional<std::string> zero_length_component_comment(const Context& c, const CodeUnit& cu) {
  if (cu.address.offset == 0) return std::nullopt;
  const CodeUnit* prev = c.defined_containing(Address{cu.address.space, cu.address.offset - 1});
  if (prev == nullptr || prev->data == nullptr) return std::nullopt;
  const program::DefinedData& d = *prev->data;
  std::string field, type;
  bool bitfield = false;
  const program::DataTypeRecord* t = c.types->find(c.types->typedef_base(d.type));
  if (t != nullptr && t->kind == TypeKind::Composite && !t->is_union) {
    // getComponentsContaining(length): zero-length components at the end; nested
    // structures with length end the search (Ghidra goes no deeper for those).
    const program::TypeComponent* last = nullptr;
    for (const program::TypeComponent& comp : t->components) {
      if (comp.offset == c.types->length(t->id) && comp.length == 0) last = &comp;
    }
    if (last == nullptr) return std::nullopt;
    char hex[16];
    std::snprintf(hex, sizeof hex, "%x", last->offset);
    field = last->name && !last->name->empty() ? *last->name : "field" + std::to_string(last->ordinal) + "_0x" + hex;
    type = c.types->name(last->type);
    bitfield = (static_cast<std::uint64_t>(last->type) >> 56) == 9;
  } else if (auto dyn = program::dynamic_components(*c.program, *c.types, d)) {
    // getComponentAt(length), else the last component.
    const program::DynamicComponent* last = nullptr;
    for (const program::DynamicComponent& comp : *dyn) {
      if (comp.offset == d.length && last == nullptr) last = &comp;
    }
    if (last != nullptr && last->ordinal < static_cast<int>(dyn->size()) - 1) last = &dyn->back();
    if (last == nullptr || last->length != 0) return std::nullopt;
    field = last->name;
    type = last->type_name;
    bitfield = last->bitfield;
  } else {
    return std::nullopt;
  }
  if (bitfield) return std::nullopt;
  // The label: the primary symbol's full name, else the type's name.
  std::string label;
  if (const program::Symbol* s = c.primary_symbol(d.address)) {
    label = c.symbols->shown_path(*s);
  } else if (c.has_dynamic_symbol(d.address)) {
    label = c.markup->dynamic_name(d.address);
  } else {
    label = c.types->name(d.type);
  }
  return "Zero-length Component: " + type + " " + label + "." + field;
}

}  // namespace

bool pre_comment_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const CodeUnit& cu = *p.cu;
  const Options& o = c.config.options;
  std::vector<std::string> autos;
  if (!cu.is_instruction()) {
    if (auto z = zero_length_component_comment(c, cu)) autos.push_back(std::move(*z));
  }
  if (cu.is_instruction()) {
    // FUNCTION_FLAG_COMMENT and SUBROUTINE_FLAG_COMMENT: a banner with a newline each side, as
    // three lines (the same text).
    const auto banner = [&](int before, std::string_view what, int after) {
      autos.emplace_back();
      autos.push_back(std::string(static_cast<std::size_t>(before), '|') + " " + std::string(what) + " " + std::string(static_cast<std::size_t>(after), '|'));
      autos.emplace_back();
    };
    if (o.boolean("Format Code.Flag Function Entry", false) && c.function_at_address(cu.address) != nullptr) {
      banner(20, "FUNCTION", 50);
    } else if (o.boolean("Format Code.Flag Subroutine Entry", false) && has_label(c, cu.address)) {
      for (const XRef& x : c.xrefs_to(cu.address, false)) {
        if (x.ref == nullptr) continue;
        const auto it = std::ranges::find_if(c.program->profile().ref_types, [&](const auto& e) { return e.id == x.ref->type; });
        if (it != c.program->profile().ref_types.end() && (it->name == "CONDITIONAL_CALL" || it->name == "UNCONDITIONAL_CALL")) {
          banner(19, "SUBROUTINE", 49);
          break;
        }
      }
    }
  }
  const std::vector<std::string> comments = c.comment_lines(cu.address, Context::Pre);
  const std::vector<std::string> offcuts = c.offcut_comments(cu, Context::Pre);
  if (!comments.empty() && !o.boolean("Pre-comments Field.Always Show the Automatic Comment", true)) autos.clear();
  if (comments.empty() && autos.empty() && offcuts.empty()) return false;
  comment_lines(c, f, autos, comments, offcuts, Style::CommentPre, c.comment_provenance(cu.address, Context::Pre));
  f.flow = o.boolean("Pre-comments Field.Enable Word Wrapping", false) ? Field::Flow::Wrapped : Field::Flow::Lines;
  return true;
}

bool post_comment_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const CodeUnit& cu = *p.cu;
  const Options& o = c.config.options;
  if (has_components(c, cu)) return false;
  std::vector<std::string> comments = c.comment_lines(cu.address, Context::Post);
  const std::vector<std::string> offcuts = c.offcut_comments(cu, Context::Post);
  const program::Provenance mark = c.comment_provenance(cu.address, Context::Post);
  const bool always_auto = o.boolean("Post-comments Field.Always Show the Automatic Comment", true);
  const bool wrap = o.boolean("Post-comments Field.Enable Word Wrapping", false);
  const int lines_after = std::max(0, o.integer("Format Code.Lines After Basic Blocks", 0));
  std::vector<std::string> autos;
  // getTextField: the automatic comment (unless the user's or a flag shows instead), the
  // comments, the offcut ones; with a flag, Lines After Basic Blocks' blank lines after.
  const auto text_field = [&](const std::vector<std::string>& shown, bool flagged) {
    if (!(((shown.empty() && !flagged) || always_auto))) autos.clear();
    if (!flagged && shown.empty() && autos.empty() && offcuts.empty()) return false;
    comment_lines(c, f, autos, shown, offcuts, Style::CommentPost, flagged ? program::Provenance::Default : mark);
    f.flow = wrap ? Field::Flow::Wrapped : Field::Flow::Lines;
    if (flagged) {
      for (int i = 0; i < lines_after; ++i) f.elements.emplace_back(std::string(), Style::CommentPost);
    }
    return true;
  };
  if (!cu.is_instruction()) {
    // Data shows post comments only when it has its own.
    if (comments.empty()) return false;
    return text_field(comments, false);
  }
  if (p.instruction == nullptr) return text_field(comments, false);
  const program::Instruction& in = *p.instruction;
  if (in.delay_slot_bytes > 0) {
    // An instruction with delay slots shows only its own comments; its notes follow the last
    // delay slot.
    if (comments.empty()) return false;
    return text_field(comments, false);
  }
  if (auto parent = delay_slot_parent(c, cu)) {
    if (parent->second) autos = auto_post_comment(c, parent->first);
  } else {
    autos = auto_post_comment(c, in);
  }
  // getTextFieldForOptions: Format Code's flags, where the user has no post comment.
  const bool flag_exits = o.boolean("Format Code.Flag Function Exits", false);
  const bool flag_jumps = o.boolean("Format Code.Flag Jumps and Returns", false);
  static const std::string kDashes(80, '-');
  const program::FlowTypeInfo flow = program::flow_type_info(in.flow_type());
  const bool falls = has_fallthrough(c, in);
  if (comments.empty()) {
    if (flag_exits && flow.terminal) {
      if (const program::Function* fn = c.function_containing(cu.address); fn != nullptr && fn->symbol != nullptr) {
        return text_field({"********** " + c.symbols->name(*fn->symbol) + " Exit ********** "}, true);
      }
    }
    if (flag_jumps && !falls) return text_field({kDashes}, true);
  }
  if (lines_after > 0 || flag_jumps) {
    // The end of a basic block: no fall-through, a delay slot, or a conditional jump that the
    // next instruction doesn't end the block after.
    bool end = !falls || in.in_delay_slot;
    if (end && flag_jumps && comments.empty()) comments = {kDashes};
    if (!end) {
      bool defer = false;
      const auto& units = c.code->all();
      if (auto next = units.find(Address{cu.address.space, cu.end().offset + 1});
          cu.end().offset != cu.address.space->max_offset() && next != units.end() && next->second.is_instruction()) {
        if (auto ni = c.instructions->get(*next->second.stored)) {
          const std::string nf = ni->flow_type();
          defer = !has_fallthrough(c, *ni) || nf == "CONDITIONAL_JUMP" || nf == "CONDITIONAL_TERMINATOR";
        }
      }
      const std::string tf = in.flow_type();
      if (!defer && (tf == "CONDITIONAL_JUMP" || tf == "CONDITIONAL_TERMINATOR")) end = true;
    }
    if (end) {
      const std::size_t shown_autos = comments.empty() || always_auto ? autos.size() : 0;
      if (comments.size() + static_cast<std::size_t>(lines_after) + shown_autos > 0) {
        // Its own multi-line field: no offcut comments, no wrapping.
        autos.resize(shown_autos);
        comment_lines(c, f, autos, comments, {}, Style::CommentPost, mark);
        for (int i = 0; i < lines_after; ++i) f.elements.emplace_back(std::string(), Style::CommentPost);
        f.flow = Field::Flow::Lines;
        return true;
      }
    }
  }
  return text_field(comments, false);
}

// --- MemoryBlockStartFieldFactory ------------------------------------------------------------

bool memory_block_start_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const CodeUnit& cu = *p.cu;
  const program::MemoryBlock* b = c.block_at(cu.address);
  if (b == nullptr || b->start != cu.address) return false;
  std::string type;
  if (b->mapped()) {
    // The first source's description: bitmap/bytemap[offset, length, mapped address].
    if (!b->subs.empty()) {
      const program::SubBlock& s = b->subs.front();
      char buf[64];
      std::snprintf(buf, sizeof buf, "[0x%llx, 0x%llx, ", static_cast<unsigned long long>(s.offset),
                    static_cast<unsigned long long>(s.length));
      type = std::string(" (") + (s.type == program::SubBlock::BitMapped ? "bitmap" : "bytemap") + buf +
             address_text(c, c.program->decode(s.long_data)) + "])";
    }
  }
  const auto line = [&](std::string s) { f.elements.emplace_back(std::move(s), Style::BlockStart); };
  line("//");
  line("// " + b->name + type);
  if (b->comment && !b->comment->empty()) line("// " + *b->comment);
  line("// " + address_text(c, b->start, true) + "-" + address_text(c, b->end(), true));
  line("//");
  f.flow = Field::Flow::Lines;
  f.max_lines = 10;
  return true;
}

// --- SourceMapFieldFactory -------------------------------------------------------------------

std::vector<const program::SourceMapEntry*> Context::source_map_entries(Address first, Address last) const {
  std::vector<const program::SourceMapEntry*> entries;
  auto it = std::ranges::upper_bound(source_map, last, {}, &program::SourceMapEntry::base);
  while (it != source_map.begin()) {
    --it;
    if (it->base.space != first.space) break;
    const std::uint64_t adjusted = it->length == 0 ? 0 : it->length - 1;
    if (it->base.offset + adjusted >= first.offset) {
      entries.push_back(&*it);
      continue;
    }
    if (it->length != 0) break;
  }
  std::ranges::reverse(entries);
  return entries;
}

bool source_map_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  const CodeUnit& cu = *p.cu;
  const Options& o = c.config.options;
  const bool everywhere = o.boolean("Source Map.Show Source Info at Every Address", false);
  const bool file_names = o.boolean("Source Map.Show Filename Only", true);
  const bool identifier = o.boolean("Source Map.Show Identifier", false);
  const int max = o.integer("Source Map.Maximum Number of Source Map Entries to Display", 4);
  std::vector<const program::SourceMapEntry*> entries = c.source_map_entries(cu.address, cu.end());
  if (entries.empty()) {
    if (!everywhere) return false;
    f.elements.emplace_back("unknown:??", Style::SourceMap);  // NO_SOURCE_INFO
    return true;
  }
  if (!everywhere) {
    std::erase_if(entries, [&](const program::SourceMapEntry* e) { return e->base < cu.address; });
    if (entries.empty()) return false;
  }
  int shown = 0;
  for (const program::SourceMapEntry* e : entries) {
    std::string text;
    auto sf = c.source_files.find(e->file_id);
    if (sf != c.source_files.end()) {
      const std::string& path = sf->second.path;
      text = file_names ? path.substr(path.rfind('/') == std::string::npos ? 0 : path.rfind('/') + 1) : path;
    }
    text += ":" + std::to_string(e->line) + " (" + std::to_string(e->length) + ")";
    if (identifier && sf != c.source_files.end()) {
      const program::SourceFile& file = sf->second;
      if (file.id_type == 0) {
        text += " [no id]";
      } else {
        text += " [" + std::string(program::source_id_type_name(file.id_type)) + "=" + file.id_string() + "]";
      }
    }
    // One that starts within the code unit in the offcut color, as the omitted line is.
    f.elements.emplace_back(std::move(text), e->base > cu.address ? Style::Comment : Style::SourceMap);
    if (++shown == max) {
      const int left = static_cast<int>(entries.size()) - max;
      if (left == 0) break;
      f.elements.emplace_back("-- " + std::to_string(left) + (left == 1 ? " entry " : " entries ") + "omitted --", Style::Comment);
      break;
    }
  }
  f.flow = Field::Flow::Lines;
  f.max_lines = max + 1;
  return true;
}

// --- EolCommentFieldFactory ------------------------------------------------------------------

namespace {

/// EolEnablement of one kind of extra comment: ALWAYS, DEFAULT (only without other
/// comments) or NEVER.
bool showing(const std::string& enablement, bool has_other) {
  return enablement == "ALWAYS" || (enablement == "DEFAULT" && !has_other);
}

/// isValidAddress: in memory and not one of the usual non-pointers.
bool valid_target(const Context& c, Address a) {
  if (!a.valid() || c.block_at(a) == nullptr) return false;
  const std::uint64_t o = a.offset;
  return o != 0 && o != 0xffffffff && o != 0xffff && o != 0xff;
}

/// Data.getValue is a Scalar of zero: integers, undefined bytes and enums with no bits set.
bool is_zero_scalar(const Context& c, const CodeUnit& cu) {
  std::int64_t len = cu.length;
  if (cu.data != nullptr) {
    const program::DataTypeRecord* t = c.types->find(c.types->typedef_base(cu.data->type));
    if (t == nullptr) return false;
    const bool scalar = t->kind == TypeKind::Enum ||
                        (t->kind == TypeKind::Builtin && t->builtin != nullptr &&
                         (t->builtin->repr == "AbstractIntegerDataType" || t->builtin->repr.starts_with("Undefined")));
    if (!scalar) return false;
  }
  const std::vector<std::uint8_t> b = c.bytes(cu.address, static_cast<int>(len));
  if (b.size() != static_cast<std::size_t>(len)) return false;
  return std::ranges::all_of(b, [](std::uint8_t x) { return x == 0; });
}

std::string value_text(const Context& c, const CodeUnit& cu) {
  if (cu.data == nullptr) {
    const std::vector<std::uint8_t> b = c.bytes(cu.address, 1);
    if (b.empty()) return "??";
    std::string rep = {"0123456789ABCDEF"[b[0] >> 4], "0123456789ABCDEF"[b[0] & 0xf], 'h'};
    if (b[0] > 31 && b[0] < 128) {
      rep += "    ";
      rep += static_cast<char>(b[0]);
    }
    return rep;
  }
  auto v = program::value_representation(*c.program, *c.types, *c.settings, c.config.guids, *cu.data);
  return v ? *v : std::string();
}

/// Reads a pointer-sized value (Memory.getInt / getLong in the program's byte order).
std::optional<std::uint64_t> read_pointer(const Context& c, Address a, int size) {
  const std::vector<std::uint8_t> b = c.bytes(a, size);
  if (static_cast<int>(b.size()) != size) return std::nullopt;
  std::uint64_t v = 0;
  for (int i = 0; i < size; ++i) {
    const std::uint8_t x = c.program->big_endian() ? b[static_cast<std::size_t>(i)] : b[static_cast<std::size_t>(size - 1 - i)];
    v = (v << 8) | x;
  }
  return v;
}

/// A line of the EOL field: its text and style, and for a referenced repeatable comment's first
/// line, the address it's from (Prepend Address to References).
struct EolLine {
  std::string text;
  Style style;
  std::optional<Address> from = {};
};

/// EolComments: the code unit's EOL comment, then the extra comments the options allow.
std::vector<EolLine> eol_comments(Context& c, const CodeUnit& cu, int max_lines, bool follow_pointers,
                                                        const std::optional<std::string>& definition) {
  const Options& o = c.config.options;
  constexpr std::string_view kExtra = "EOL Comments Field.Auto Comments";
  const std::string repeatable_mode = o.state(kExtra, "extraCommentRepeatable").value_or("DEFAULT");
  const std::string ref_repeatable_mode = o.state(kExtra, "extraCommentRefRepeatable").value_or("DEFAULT");
  const std::string auto_data = o.state(kExtra, "extraCommentAutoData").value_or("DEFAULT");
  const std::string auto_function = o.state(kExtra, "extraCommentAutoFunction").value_or("DEFAULT");
  const bool abbreviated = o.state(kExtra, "extraCommentUseAbbreviated").value_or("true") == "true";

  std::vector<std::string> eols, repeatables, autos;
  std::vector<std::pair<Address, std::vector<std::string>>> ref_repeatables;
  const auto size = [&] {
    std::size_t n = eols.size() + repeatables.size() + autos.size();
    for (const auto& r : ref_repeatables) n += r.second.size();
    return static_cast<int>(n);
  };
  const auto add_strings = [&](const std::vector<std::string>& from, std::vector<std::string>& to) {
    const int space = max_lines - size();
    for (const std::string& s : from) {
      to.push_back(s);
      if (static_cast<int>(to.size()) == space) return;
    }
  };

  if (cu.data != nullptr) {
    if (auto cmt = data_eol(c, cu.address, cu.data->type, 0)) add_strings(split_lines(*cmt), eols);
  } else {
    add_strings(c.comment_lines(cu.address, Context::Eol), eols);
  }
  // DataComponent.getComment: the definition's comment when none is stored.
  if (eols.empty() && definition) add_strings(split_lines(*definition), eols);
  if (showing(repeatable_mode, !eols.empty())) add_strings(c.comment_lines(cu.address, Context::Repeatable), repeatables);

  // The references from the code unit, sorted (loadReferences).
  std::vector<const program::Reference*> refs;
  bool refs_loaded = false;
  const auto load_refs = [&] {
    if (refs_loaded) return;
    refs_loaded = true;
    const int max = std::min(100, max_lines - size());
    const Address end = cu.end();
    for (auto it = c.refs->from().lower_bound(cu.address); it != c.refs->from().end() && it->first.space == cu.address.space &&
                                                            it->first <= end && static_cast<int>(refs.size()) < max;
         ++it) {
      for (const program::Reference& r : it->second) refs.push_back(&r);
    }
    std::ranges::stable_sort(refs, [](const program::Reference* x, const program::Reference* y) {
      if (x->from != y->from) return x->from < y->from;
      if (x->op != y->op) return x->op < y->op;
      return x->to < y->to;
    });
  };
  const auto is_memory = [](Address a) {
    if (!a.valid()) return false;
    const program::AddressSpace* s = a.space->is_overlay() ? a.space->overlay_base : a.space;
    return s->type == program::SpaceType::Ram || s->type == program::SpaceType::Code || s->type == program::SpaceType::Other;
  };

  if (showing(ref_repeatable_mode, !(eols.empty() && repeatables.empty()))) {
    // getRepeatableComments(true): each referenced address's repeatable comment (or its
    // function's, or its code unit's).
    load_refs();
    const int space = max_lines - size();
    std::vector<Address> seen;
    int total = 0;
    for (const program::Reference* r : refs) {
      if (static_cast<int>(seen.size()) >= space) break;
      std::vector<std::string> lines = c.comment_lines(r->to, Context::Repeatable);
      if (lines.empty() || std::ranges::all_of(lines, is_blank) || std::ranges::find(seen, r->to) != seen.end()) continue;
      seen.push_back(r->to);
      total += static_cast<int>(lines.size());
      ref_repeatables.emplace_back(r->to, std::move(lines));
      if (total == space) break;
    }
  }

  const bool has_other = !(eols.empty() && repeatables.empty() && ref_repeatables.empty());
  if (auto_data == "ALWAYS" || auto_function == "ALWAYS" || showing(auto_data, has_other) || showing(auto_function, has_other)) {
    load_refs();
    std::vector<std::string> previews;
    const auto add = [&](std::string s) {
      if (std::ranges::find(previews, s) == previews.end()) previews.push_back(std::move(s));
    };
    if (refs.empty()) {
      // getPreviewForNoReferences: an undefined item that looks like a pointer.
      bool undefined = cu.data == nullptr;
      if (cu.data != nullptr) {
        const program::DataTypeRecord* t = c.types->find(cu.data->type);
        undefined = cu.data->type == 0 || (t != nullptr && t->builtin != nullptr && t->builtin->repr.starts_with("Undefined"));
      }
      const auto& blocks = c.blocks;
      const bool whole_space = !blocks.empty() && blocks.front()->start.offset == 0 &&
                               blocks.back()->end().offset == blocks.back()->start.space->max_offset();
      const int align = std::max(1, c.instructions->alignment());
      if (!cu.is_instruction() && undefined && !whole_space && cu.address.offset % static_cast<std::uint64_t>(align) == 0) {
        const int psize = c.program->pointer_size();
        if (psize == 4 || psize == 8) {
          if (auto v = read_pointer(c, cu.address, psize); v && *v != 0) {
            std::uint64_t off = *v;
            if (psize == 4) off *= std::max(1u, cu.address.space->word_size);
            Address target{cu.address.space, off & cu.address.space->max_offset()};
            // Address.getNewAddress: an overlay address only inside the overlay's blocks.
            if (target.space->is_overlay() && c.block_at(target) == nullptr) target.space = target.space->overlay_base;
            if ((off & cu.address.space->max_offset()) == off && c.block_at(target) != nullptr) {
              add("?  ->  " + address_text(c, target));
            }
          }
        }
      }
    } else {
      const int space = max_lines - size();
      for (const program::Reference* r : refs) {
        if (static_cast<int>(previews.size()) >= space) break;
        if (!is_memory(r->to) || !valid_target(c, r->to)) continue;
        const RefKind k = c.kind(r->type);
        // createFunctionCallPreview: a call shows the called function's signature; other
        // flows show nothing.
        if (auto_function != "NEVER" && k.flow() && !k.indirect) {
          if (k.call) {
            if (const program::Function* fn = c.function_at_address(r->to)) add(c.prototype_string(*fn, false));
          }
          continue;
        }
        auto target = c.unit_containing(r->to);
        if (!target || target->is_instruction()) continue;
        if (k.indirect) {
          // createIndirectDataReferencePreview: what a pointer there points to.
          if (target->data != nullptr && is_pointer(c, *target->data)) {
            const program::Reference* pref = nullptr;
            if (auto it = c.refs->from().find(r->to); it != c.refs->from().end()) {
              for (const program::Reference& x : it->second) {
                if (x.op == 0 && x.primary) pref = &x;
              }
            }
            if (pref != nullptr) {
              const program::Symbol* s = c.primary_symbol(pref->to);
              const bool dynamic = s == nullptr;
              if (follow_pointers && r->op != -1 && !dynamic) continue;  // the operand shows it
              add("-> " + (s != nullptr ? c.symbols->shown_name(*s) : c.markup->dynamic_name(pref->to)));
            } else if (auto v = read_pointer(c, target->address, std::min(8, target->length)); v && *v != 0) {
              add("-> " + address_text(c, Address{target->address.space, *v}));
            }
          }
          continue;
        }
        // handleDirectDataReferencePreview: "= " and the value there; inside a string, the
        // rest of the string (abbreviated comments); inside other data, nothing.
        if (is_zero_scalar(c, *target)) continue;
        std::string value;
        if (target->address != r->to && abbreviated) {
          if (target->data != nullptr) {
            const int diff = static_cast<int>(r->to.offset - target->address.offset);
            const program::StringData sd = program::string_data(*c.program, *c.types, *c.settings, *target->data, diff);
            if (sd.is_string) {
              value = sd.offcut_invalid ? std::string() : sd.representation.value_or("");
            } else if (diff >= target->length) {
              value = value_text(c, *target);
            }
          }
        } else {
          value = value_text(c, *target);
        }
        if (!is_blank(value)) add("= " + value);
      }
    }
    add_strings(previews, autos);
  }

  std::vector<EolLine> out;
  for (std::string& s : eols) out.push_back({std::move(s), Style::CommentEol});
  for (std::string& s : repeatables) out.push_back({std::move(s), Style::CommentRepeatable});
  for (auto& [from, lines] : ref_repeatables) {
    for (std::size_t i = 0; i < lines.size(); ++i) {
      out.push_back({std::move(lines[i]), Style::CommentRefRepeatable, i == 0 ? std::optional<Address>(from) : std::nullopt});
    }
  }
  for (std::string& s : autos) out.push_back({std::move(s), Style::CommentAuto});
  for (std::string& s : c.offcut_comments(cu, Context::Eol)) out.push_back({std::move(s), Style::Comment});
  return out;
}

}  // namespace

bool eol_comment_field(Context& c, const Proxy& p, Field& f) {
  if (!is_code_unit(p)) return false;
  // An open composite's comments show on its components instead.
  if (p.open) return false;
  const Options& o = c.config.options;
  const int max_lines = o.integer("EOL Comments Field.Maximum Lines", 6);
  const bool follow = o.boolean("Operands Field.Follow Read or Indirect Pointer References", true);
  const bool semicolon = o.boolean("EOL Comments Field.Prepend Semicolon", false);
  // Prepend Address to References: a referenced repeatable comment starts with its address, as
  // an {@address} annotation (EolCommentFieldFactory.prependRefAddress).
  const bool prepend_address = o.boolean("EOL Comments Field.Prepend Address to References", false);
  auto comments = eol_comments(c, *p.cu, max_lines, follow, p.component != nullptr ? p.component->comment : std::nullopt);
  const program::Provenance eol_mark = c.comment_provenance(p.cu->address, Context::Eol);
  const program::Provenance repeatable_mark = c.comment_provenance(p.cu->address, Context::Repeatable);
  for (auto& [text, style, from] : comments) {
    // Automatic comments are shown raw; the rest parse annotations.
    Element e = style == Style::CommentAuto ? Element(expand_tabs(text), style) : comment_element(c, text, style);
    const program::Provenance mark = style == Style::CommentEol ? eol_mark : style == Style::CommentRepeatable ? repeatable_mark : program::Provenance::Default;
    for (Run& r : e.runs) r.mark = mark;
    if (prepend_address && from) {
      Element address = comment_element(c, "{@address " + program::ghidra_address_string(*from) + "}", style);
      address.runs.push_back(Run{" ", style});
      e.runs.insert(e.runs.begin(), address.runs.begin(), address.runs.end());
    }
    if (semicolon) e.runs.insert(e.runs.begin(), Run{"; ", style});
    f.elements.push_back(std::move(e));
  }
  if (f.elements.empty()) return false;
  f.flow = o.boolean("EOL Comments Field.Enable Word Wrapping", false) ? Field::Flow::Wrapped : Field::Flow::Lines;
  f.max_lines = max_lines;
  return true;
}

}  // namespace geryon::listing
