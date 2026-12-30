#include "geryon/decomp/high.hh"

#include <algorithm>
#include <map>

namespace geryon::decomp {

namespace {

Result<HighType> read_type(const Ids& ids, Decoder& in);

/// More blocks, or edges in a block, than any function has: what's read past it is bad input.
constexpr std::int64_t kMaxBlocks = 1 << 22;

// Varnode.decodePieces, each of them "space:offset:size".
Result<program::VariableStorage> storage_of_pieces(const std::map<int, std::string>& pieces, const program::AddressFactory& spaces) {
  program::VariableStorage out;
  out.kind = program::VariableStorage::Kind::Varnodes;
  for (const auto& [index, text] : pieces) {
    const auto first = text.find(':');
    const auto second = text.find(':', first + 1);
    const program::AddressSpace* space = first != std::string::npos ? spaces.find(text.substr(0, first)) : nullptr;
    if (space == nullptr || second == std::string::npos) return fail(Errc::Parse, "decompiler: a bad piece of a join");
    const std::uint64_t offset = std::stoull(text.substr(first + 1, second - first - 1), nullptr, 16);
    out.varnodes.push_back({program::Address{space, space->normal_offset(offset)}, std::stoi(text.substr(second + 1))});
  }
  return out;
}

struct Reader {
  const Ids& ids;
  const program::AddressFactory& spaces;
  Decoder& in;
  HighTree& tree;
  int a_ref = ids.attribute("ref"), a_size = ids.attribute("size"), a_space = ids.attribute("space"), a_offset = ids.attribute("offset");
  int a_group = ids.attribute("grp"), a_persists = ids.attribute("persists"), a_tied = ids.attribute("addrtied");
  int a_unaffected = ids.attribute("unaff"), a_input = ids.attribute("input"), a_volatile = ids.attribute("volatile");
  int e_void = ids.element("void"), e_block = ids.element("block"), e_blockedge = ids.element("blockedge"), e_op = ids.element("op");
  int e_range = ids.element("range");
  int e_spaceid = ids.element("spaceid"), e_iop = ids.element("iop"), a_name = ids.attribute("name"), a_value = ids.attribute("value");
  int a_piece = ids.attribute("piece");  // the rest run on from it
  int a_logical = ids.attribute("logicalsize");
  int next_unique = 0;  ///< PcodeSyntaxTree's uniqId: one past the highest id so far

  /// A varnode's attributes, into one known by its ref or a new one; its index.
  Result<int> varnode() {
    const int element = in.open();
    if (element == 0) return fail(Errc::Parse, "decompiler: expected a varnode");
    if (element == e_void) {
      in.close();
      return -1;
    }
    HighVarnode v;
    if (element == e_spaceid || element == e_iop) {
      // AddressXML.decode: a constant of the space's getSpaceID, or of the op's reference.
      for (int id = in.next_attribute(); id != 0; id = in.next_attribute()) {
        if (element == e_spaceid && id == a_name) {
          auto r = in.read_space("");
          if (r && *r != nullptr) v.special = static_cast<std::uint64_t>(static_cast<std::uint32_t>((*r)->space_id()));
        } else if (element == e_iop && id == a_value) {
          auto r = in.read_unsigned("");
          if (!r) return std::unexpected(r.error());
          v.special = *r;
        }
      }
      in.close();
      v.size = 4;
      v.unique = next_unique++;
      const int index = static_cast<int>(tree.varnodes.size());
      tree.varnodes.push_back(std::move(v));
      return index;
    }
    int ref = -1;
    std::uint64_t logical = 0;
    std::map<int, std::string> pieces;
    for (int id = in.next_attribute(); id != 0; id = in.next_attribute()) {
      if (id == a_ref) {
        auto r = in.read_unsigned("");
        if (!r) return std::unexpected(r.error());
        ref = static_cast<int>(*r);
        if (auto known = tree.varnode_by_ref.find(ref); known != tree.varnode_by_ref.end()) {
          in.close();
          return known->second;
        }
      } else if (id == a_size) {
        auto r = in.read_signed("");
        if (!r) return std::unexpected(r.error());
        v.size = static_cast<int>(*r);
      } else if (id == a_space) {
        auto r = in.read_space("");
        v.space = r ? *r : nullptr;  // a special one holds no program address
      } else if (id == a_offset) {
        auto r = in.read_unsigned("");
        if (!r) return std::unexpected(r.error());
        v.offset = *r;
      } else if (id == a_group) {
        auto r = in.read_signed("");
        if (!r) return std::unexpected(r.error());
        v.group = static_cast<int>(*r);
      } else if (id == a_persists || id == a_tied || id == a_unaffected || id == a_input || id == a_volatile) {
        auto r = in.read_bool("");
        if (!r) return std::unexpected(r.error());
        (id == a_persists ? v.persists : id == a_tied ? v.addr_tied : id == a_unaffected ? v.unaffected : id == a_input ? v.input : v.is_volatile) = *r;
      } else if (id == a_logical) {
        auto r = in.read_unsigned("");
        if (!r) return std::unexpected(r.error());
        logical = *r;
      } else if (id >= a_piece && id < a_piece + 64) {
        auto text = in.read_string("");
        if (!text) return std::unexpected(text.error());
        pieces[id - a_piece] = std::move(*text);
      }
    }
    in.close();
    if (!pieces.empty()) {
      auto storage = storage_of_pieces(pieces, spaces);
      if (!storage) return std::unexpected(storage.error());
      // Varnode.decodePieces: the logical whole's size where it's given (one piece wider than
      // what's in it, as an x87 register holding a double), else the pieces'.
      v.size = logical != 0 ? static_cast<int>(logical) : storage->size();
      v.join = std::move(*storage);
    }
    if (v.space != nullptr) v.offset = v.space->normal_offset(v.offset);
    v.ref = ref;
    if (ref != -1) {
      v.unique = ref;
      next_unique = std::max(next_unique, ref + 1);
    } else {
      v.unique = next_unique++;
    }
    const int index = static_cast<int>(tree.varnodes.size());
    tree.varnodes.push_back(std::move(v));
    if (ref != -1) tree.varnode_by_ref.emplace(ref, index);
    return index;
  }

  Result<void> op(int block) {
    (void)in.open();
    HighOp o;
    auto code = in.read_signed("code");
    if (!code) return std::unexpected(code.error());
    o.code = static_cast<int>(*code);
    o.block = block;
    o.order = static_cast<int>(tree.blocks[static_cast<std::size_t>(block)].ops.size());
    // SequenceNumber.decode.
    (void)in.open();
    if (in.has("uniq")) {
      auto uniq = in.read_unsigned("uniq");
      if (!uniq) return std::unexpected(uniq.error());
      o.uniq = static_cast<std::uint32_t>(*uniq);
    }
    auto at = in.read_address_attributes();
    if (!at) return std::unexpected(at.error());
    o.address = *at;
    in.close();
    auto output = varnode();
    if (!output) return std::unexpected(output.error());
    o.output = *output;
    const int index = static_cast<int>(tree.ops.size());
    while (in.peek() != 0) {
      auto input = varnode();
      if (!input) return std::unexpected(input.error());
      o.inputs.push_back(*input);
      if (*input >= 0) tree.varnodes[static_cast<std::size_t>(*input)].reads.push_back(index);
    }
    in.close();
    if (o.output >= 0) {
      // PcodeSyntaxTree.setOutput: a varnode another op wrote is taken from it (and is no longer
      // an input), and VarnodeBank.setDef gives no output where it's a constant or still an
      // input. The decompiler sends such ops in its partial styles (PowerPC's register style
      // writes a constant).
      HighVarnode& out = tree.varnodes[static_cast<std::size_t>(o.output)];
      if (out.def >= 0) {
        tree.ops[static_cast<std::size_t>(out.def)].output = -1;
        out.def = -1;
        out.input = false;
      }
      const bool constant = out.special || (out.space != nullptr && out.space->type == program::SpaceType::Constant);
      if (constant || out.input) {
        o.output = -1;
      } else {
        out.def = index;
      }
    }
    tree.op_by_uniq.emplace(o.uniq, index);
    tree.blocks[static_cast<std::size_t>(block)].ops.push_back(index);
    tree.ops.push_back(std::move(o));
    return {};
  }

  HighBlock& block_at(std::size_t index) {
    if (tree.blocks.size() <= index) tree.blocks.resize(index + 1);
    return tree.blocks[index];
  }

  Result<void> block() {
    (void)in.open();
    auto index = in.read_signed("index");
    if (!index) return std::unexpected(index.error());
    if (*index < 0 || *index > kMaxBlocks) return fail(Errc::Parse, "decompiler: a block's index is out of range");
    const auto at = static_cast<std::size_t>(*index);
    (void)block_at(at);
    (void)in.open();  // <rangelist>
    while (in.peek() == e_range) {
      (void)in.open();
      auto space = in.read_space("space");
      if (!space) return std::unexpected(space.error());
      auto first = in.read_unsigned("first");
      if (!first) return std::unexpected(first.error());
      auto last = in.read_unsigned("last");
      if (!last) return std::unexpected(last.error());
      tree.blocks[at].cover.emplace_back(program::Address{*space, *first}, program::Address{*space, *last});
      in.close();
    }
    in.close();
    while (in.peek() != 0) {
      if (auto r = op(static_cast<int>(at)); !r) return r;
    }
    in.close();
    return {};
  }

  Result<void> block_edges() {
    (void)in.open();
    auto index = in.read_signed("index");
    if (!index) return std::unexpected(index.error());
    if (*index < 0 || *index > kMaxBlocks) return fail(Errc::Parse, "decompiler: a block edge's index is out of range");
    while (in.peek() != 0) {
      (void)in.open();
      auto end = in.read_signed("end");
      if (!end) return std::unexpected(end.error());
      auto rev = in.read_signed("rev");
      if (!rev) return std::unexpected(rev.error());
      in.close();
      if (*end < 0 || *end > kMaxBlocks || *rev < 0 || *rev > kMaxBlocks) return fail(Errc::Parse, "decompiler: a block edge is out of range");
      // PcodeBlock.decodeNextInEdge: an in-edge, in order, and the source's out-edge at the
      // place the edge names (its reverse index), which isn't the order they're read in: a
      // conditional's false and true successors are its first and second.
      block_at(static_cast<std::size_t>(*index)).in.push_back(static_cast<int>(*end));
      std::vector<int>& out = block_at(static_cast<std::size_t>(*end)).out;
      const auto at = static_cast<std::size_t>(*rev);
      if (out.size() <= at) out.resize(at + 1, -1);
      out[at] = static_cast<int>(*index);
    }
    in.close();
    return {};
  }

  /// After every edge is read: a place no edge filled (Ghidra's null) taken out.
  void drop_missing_edges() {
    for (HighBlock& b : tree.blocks) std::erase(b.out, -1);
  }

  Result<void> ast() {
    (void)in.open();
    (void)in.open();  // <varnodes>
    while (in.peek() != 0) {
      auto v = varnode();
      if (!v) return std::unexpected(v.error());
    }
    in.close();
    for (int element = in.peek(); element != 0; element = in.peek()) {
      auto r = element == e_block ? block() : block_edges();
      if (!r) return r;
    }
    in.close();
    drop_missing_edges();
    return {};
  }

  Result<void> highlist() {
    (void)in.open();
    while (in.peek() != 0) {
      (void)in.open();
      HighVariable high;
      auto kind = in.read_string("class");
      if (!kind) return std::unexpected(kind.error());
      switch (kind->empty() ? 'o' : kind->front()) {
        case 'g': high.kind = HighVariable::Kind::Global; break;
        case 'l': high.kind = HighVariable::Kind::Local; break;
        case 'p': high.kind = HighVariable::Kind::Param; break;
        case 'c': high.kind = HighVariable::Kind::Constant; break;
        default: break;
      }
      if (in.has("symref")) {
        auto symbol = in.read_unsigned("symref");
        if (!symbol) return std::unexpected(symbol.error());
        high.symbol = *symbol;
      }
      if (in.has("offset")) {
        auto offset = in.read_signed("offset");
        if (!offset) return std::unexpected(offset.error());
        high.offset = static_cast<int>(*offset);
      }
      auto representative = in.read_unsigned("repref");
      if (!representative) return std::unexpected(representative.error());
      high.representative = tree.varnode(static_cast<int>(*representative));
      // Its data type (HighVariable.decode's decodeDataType).
      auto type = read_type(ids, in);
      if (!type) return std::unexpected(type.error());
      high.type = std::make_shared<const HighType>(std::move(*type));
      const int index = static_cast<int>(tree.variables.size());
      while (in.peek() != 0) {
        auto v = varnode();
        if (!v) return std::unexpected(v.error());
        if (*v >= 0) {
          high.instances.push_back(*v);
          tree.varnodes[static_cast<std::size_t>(*v)].high = index;
        }
      }
      in.close();
      tree.variables.push_back(std::move(high));
    }
    in.close();
    return {};
  }
};

}  // namespace

int HighTree::op(std::uint32_t uniq) const {
  auto it = op_by_uniq.find(uniq);
  return it != op_by_uniq.end() ? it->second : -1;
}

int HighTree::varnode(int ref) const {
  auto it = varnode_by_ref.find(ref);
  return it != varnode_by_ref.end() ? it->second : -1;
}

Result<void> decode_tree(const Ids& ids, const program::AddressFactory& spaces, Decoder& in, HighTree& tree) {
  Reader reader{ids, spaces, in, tree};
  return in.peek() == ids.element("highlist") ? reader.highlist() : reader.ast();
}

namespace {

Result<HighType> read_type(const Ids& ids, Decoder& in) {
  const int element = in.open();
  HighType out;
  if (element == 0) return fail(Errc::Parse, "decompiler: expected a data type");
  if (element == ids.element("void")) {
    in.close();
    out.kind = HighType::Kind::Void;
    return out;
  }
  if (in.has("name")) {
    auto name = in.read_string("name");
    if (name) out.name = std::move(*name);
  }
  if (in.has("id")) {
    auto id = in.read_unsigned("id");
    if (id) out.id = *id;
  }
  if (!out.name.empty() || element != ids.element("type")) {
    in.close();
    return out;
  }
  auto meta = in.read_string("metatype");
  if (!meta) return std::unexpected(meta.error());
  if (*meta == "ptr" || *meta == "array") {
    out.kind = *meta == "ptr" ? HighType::Kind::Pointer : HighType::Kind::Array;
    if (in.has("size")) {
      auto size = in.read_signed("size");
      if (size) out.size = static_cast<int>(*size);
    }
    if (in.has("arraysize")) {
      auto count = in.read_signed("arraysize");
      if (count) out.count = static_cast<int>(*count);
    }
    if (in.peek() != 0) {
      auto target = read_type(ids, in);
      if (!target) return std::unexpected(target.error());
      out.target = std::make_shared<const HighType>(std::move(*target));
    }
  } else if (*meta == "spacebase") {
    out.kind = HighType::Kind::Void;
  } else if (*meta == "partunion") {
    // TypePartialUnion.encode: its size and offset, then the union's reference.
    if (in.has("size")) {
      auto size = in.read_signed("size");
      if (size) out.size = static_cast<int>(*size);
    }
    if (in.has("offset")) {
      auto offset = in.read_signed("offset");
      if (offset) out.container_offset = static_cast<int>(*offset);
    }
    if (in.peek() != 0) {
      auto container = read_type(ids, in);
      if (!container) return std::unexpected(container.error());
      out.container = std::make_shared<const HighType>(std::move(*container));
    }
  } else if (in.has("size")) {
    auto size = in.read_signed("size");
    if (size) out.size = static_cast<int>(*size);
  }
  in.close();
  return out;
}

/// AddressXML.decodeStorageFromAttributes, on the open <addr>.
Result<program::VariableStorage> read_storage(const Ids& ids, Decoder& in, const program::AddressFactory& spaces) {
  program::VariableStorage out;
  out.kind = program::VariableStorage::Kind::Varnodes;
  // Varnode.decodePieces: the pieces' attributes run on from the first one's.
  const int first_piece = ids.attribute("piece");
  std::map<int, std::string> pieces;
  for (int id = in.next_attribute(); id != 0; id = in.next_attribute()) {
    if (id < first_piece || id >= first_piece + 64) continue;
    auto text = in.read_string("");
    if (!text) return std::unexpected(text.error());
    pieces[id - first_piece] = std::move(*text);
  }
  if (!pieces.empty()) return storage_of_pieces(pieces, spaces);
  int size = 0;
  if (in.has("size")) {
    auto given = in.read_signed("size");
    if (given) size = static_cast<int>(*given);
  }
  auto at = in.read_address_attributes();
  if (!at) return std::unexpected(at.error());
  out.varnodes.push_back({*at, size});
  return out;
}

}  // namespace

Result<void> decode_locals(const Ids& ids, const program::AddressFactory& spaces, Decoder& in, HighLocals& locals) {
  if (auto r = in.open("localdb"); !r) return r;
  if (auto r = in.open("scope"); !r) return r;
  (void)in.open();  // its parent
  in.close();
  (void)in.open();  // its address range
  in.close();
  const int e_symbollist = ids.element("symbollist"), e_hash = ids.element("hash"), e_symbol = ids.element("symbol");
  if (in.peek() == e_symbollist) {
    (void)in.open();
    while (in.peek() != 0) {
      (void)in.open();  // <mapsym>
      const int kind = in.peek();
      (void)in.open();  // <symbol> or <equatesymbol>
      HighSymbol s;
      s.order = locals.mapped++;
      for (int attribute = in.next_attribute(); attribute != 0; attribute = in.next_attribute()) {
        if (attribute == ids.attribute("id")) {
          auto v = in.read_unsigned("");
          if (v) s.id = *v;
        } else if (attribute == ids.attribute("name")) {
          auto v = in.read_string("");
          if (v) s.name = std::move(*v);
        } else if (attribute == ids.attribute("typelock") || attribute == ids.attribute("namelock") || attribute == ids.attribute("thisptr") ||
                   attribute == ids.attribute("hiddenretparm")) {
          auto v = in.read_bool("");
          if (!v) continue;
          (attribute == ids.attribute("typelock") ? s.type_lock : attribute == ids.attribute("namelock") ? s.name_lock : attribute == ids.attribute("thisptr") ? s.is_this : s.is_hidden) = *v;
        } else if (attribute == ids.attribute("cat")) {
          auto v = in.read_signed("");
          if (v) s.category = static_cast<int>(*v);
        } else if (attribute == ids.attribute("index")) {
          auto v = in.read_unsigned("");
          if (v) s.index = static_cast<int>(*v);
        }
      }
      if (kind == e_symbol) {
        auto type = read_type(ids, in);
        if (!type) return std::unexpected(type.error());
        s.type = std::move(*type);
      }
      in.close();
      if (s.index >= 0 && s.name.starts_with("$$undef")) s.name = "param_" + std::to_string(s.index + 1);
      bool mapped = false;  // the first entry is the whole symbol
      for (int part = in.peek(); part != 0; part = in.peek()) {
        (void)in.open();
        if (part == e_hash) {
          auto value = in.read_unsigned("val");
          if (!value) return std::unexpected(value.error());
          if (!mapped) s.hash = *value;
        } else {
          auto storage = read_storage(ids, in, spaces);
          if (storage && !mapped) s.storage = std::move(*storage);
        }
        in.close();
        mapped = true;
        (void)in.open();  // <rangelist>
        if (in.peek() != 0) {
          (void)in.open();
          auto space = in.read_space("space");
          auto first = in.read_unsigned("first");
          if (space && first && !s.first_use) s.first_use = program::Address{*space, *first};
          in.close();
        }
        in.close();
      }
      in.close();
      (kind == e_symbol ? locals.symbols : locals.equates).push_back(std::move(s));
    }
    in.close();
  }
  in.close();
  in.close();
  std::ranges::stable_sort(locals.symbols, {}, &HighSymbol::id);
  std::vector<std::pair<int, int>> slots;
  for (std::size_t i = 0; i < locals.symbols.size(); ++i) {
    if (locals.symbols[i].is_parameter()) slots.emplace_back(locals.symbols[i].index, static_cast<int>(i));
  }
  std::ranges::stable_sort(slots);
  locals.params.clear();
  for (const auto& [slot, index] : slots) locals.params.push_back(index);
  return {};
}

Result<void> decode_prototype(const Ids& ids, const program::AddressFactory& spaces, Decoder& in, HighLocals& locals) {
  (void)in.open();
  auto model = in.read_string("model");
  if (!model) return std::unexpected(model.error());
  locals.convention = std::move(*model);
  if (in.has("dotdotdot")) {
    auto dots = in.read_bool("dotdotdot");
    if (dots) locals.varargs = *dots;
  }
  if (in.peek() == ids.element("returnsym")) {
    (void)in.open();
    (void)in.open();
    locals.return_storage.kind = program::VariableStorage::Kind::Void;  // no address says there's no return
    if (in.has("space")) {
      auto storage = read_storage(ids, in, spaces);
      if (storage) locals.return_storage = std::move(*storage);
    }
    in.close();
    auto type = read_type(ids, in);
    if (!type) return std::unexpected(type.error());
    locals.return_type = std::move(*type);
    in.close();
  }
  in.close();
  return {};
}

std::vector<const HighSymbol*> HighLocals::in_map_order() const {
  std::uint64_t capacity = 16;
  while (static_cast<double>(mapped) > 0.75 * static_cast<double>(capacity)) capacity *= 2;
  const auto bucket = [&](std::uint64_t id) {
    const auto hash = static_cast<std::uint32_t>(id ^ (id >> 32));
    return (hash ^ (hash >> 16)) & (capacity - 1);
  };
  std::vector<const HighSymbol*> out;
  for (const HighSymbol& s : symbols) out.push_back(&s);
  for (const HighSymbol& s : equates) out.push_back(&s);
  std::ranges::stable_sort(out, [&](const HighSymbol* a, const HighSymbol* b) {
    const auto x = bucket(a->id), y = bucket(b->id);
    return x != y ? x < y : a->order < b->order;
  });
  return out;
}

const HighSymbol* HighLocals::find(std::uint64_t id) const {
  const auto it = std::ranges::lower_bound(symbols, id, {}, &HighSymbol::id);
  return it != symbols.end() && it->id == id ? &*it : nullptr;
}

int symbol_variable(const HighTree& tree, std::uint64_t symbol) {
  int found = -1, size = 0;
  for (std::size_t i = 0; i < tree.variables.size(); ++i) {
    const HighVariable& v = tree.variables[i];
    if (v.symbol != symbol || (v.kind != HighVariable::Kind::Local && v.kind != HighVariable::Kind::Param) || v.representative < 0) continue;
    const int here = tree.varnodes[static_cast<std::size_t>(v.representative)].size;
    if (found < 0 || here > size) {
      found = static_cast<int>(i);
      size = here;
    }
  }
  return found;
}

std::optional<program::Address> global_address(const HighTree& tree, const HighVariable& v) {
  for (const int k : v.instances) {
    const HighVarnode& at = tree.varnodes[static_cast<std::size_t>(k)];
    if (at.space != nullptr && at.space->is_memory()) return program::Address{at.space, at.offset - static_cast<std::uint64_t>(std::max(v.offset, 0))};
  }
  return std::nullopt;
}

int global_variable_at(const HighTree& tree, program::Address at) {
  for (std::size_t i = 0; i < tree.variables.size(); ++i) {
    const HighVariable& v = tree.variables[i];
    if (v.kind == HighVariable::Kind::Global && global_address(tree, v) == at) return static_cast<int>(i);
  }
  return -1;
}

bool requires_dynamic_storage(const HighTree& tree, int representative) {
  if (representative < 0) return false;
  const HighVarnode& v = tree.varnodes[static_cast<std::size_t>(representative)];
  if (v.space == nullptr) return false;
  if (v.space->type == program::SpaceType::Unique) return true;
  return v.space->is_stack() && !v.addr_tied;
}

}  // namespace geryon::decomp
