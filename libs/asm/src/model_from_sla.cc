// The language model read from libsla: the one place libs/asm touches libsla's types.

#include <functional>
#include <map>

#include "geryon/asm/model.hh"
#include "geryon/lang/language.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/address.hh"
#include "geryon/program/registers.hh"
#include "sleighbase.hh"
#include "slghpatexpress.hh"
#include "slghpattern.hh"
#include "slghsymbol.hh"

namespace geryon::assembler {

namespace {

Symbol::Kind kind_of(ghidra::SleighSymbol::symbol_type t) {
  using T = ghidra::SleighSymbol;
  switch (t) {
    case T::subtable_symbol: return Symbol::Kind::Subtable;
    case T::varnodelist_symbol: return Symbol::Kind::VarnodeList;
    case T::varnode_symbol: return Symbol::Kind::Varnode;
    case T::valuemap_symbol: return Symbol::Kind::ValueMap;
    case T::name_symbol: return Symbol::Kind::Name;
    case T::value_symbol: return Symbol::Kind::Value;
    case T::context_symbol: return Symbol::Kind::Context;
    case T::operand_symbol: return Symbol::Kind::Operand;
    case T::start_symbol: return Symbol::Kind::Start;
    case T::end_symbol: return Symbol::Kind::End;
    case T::next2_symbol: return Symbol::Kind::Next2;
    case T::userop_symbol: return Symbol::Kind::UserOp;
    default: return Symbol::Kind::Other;
  }
}

PatternBlock::Sla sla_block(const ghidra::PatternBlock& b) {
  PatternBlock::Sla s;
  s.offset = b.getOffset();
  s.nonzero = b.getNonZeroSize();
  for (const ghidra::uintm w : b.getMaskVector()) s.maskvec.push_back(static_cast<std::uint32_t>(w));
  for (const ghidra::uintm w : b.getValueVector()) s.valvec.push_back(static_cast<std::uint32_t>(w));
  s.always_true = b.alwaysTrue();
  s.always_false = b.alwaysFalse();
  return s;
}

}  // namespace

Result<std::unique_ptr<Language>> Language::build(const lang::SleighDisassembler& sleigh, const program::AddressFactory& spaces,
                                                  const program::RegisterModel& registers, const std::vector<program::ContextDefault>& pspec_defaults) {
  const ghidra::SleighBase& sb = sleigh.sleigh_base();
  auto out = std::make_unique<Language>();
  Language& L = *out;
  L.sleigh_ = &sleigh;
  L.default_space_ = spaces.default_space();
  L.constant_space_ = spaces.find("const");
  L.alignment_ = sleigh.instruction_alignment();

  std::map<const ghidra::SleighSymbol*, Symbol*> symbol_of;
  std::map<const ghidra::Constructor*, Constructor*> constructor_of;
  std::map<const ghidra::PatternExpression*, const Expr*> expr_of;
  std::string problem;

  // Pass 1: every symbol, and each table's constructors (filled in below, so that operand values
  // can name them).
  const int count = sb.numSymbols();
  for (int id = 0; id < count; ++id) {
    ghidra::SleighSymbol* s = sb.findSymbol(static_cast<ghidra::uintm>(id));
    if (s == nullptr) continue;
    Symbol sym;
    sym.id = static_cast<int>(s->getId());
    sym.name = s->getName();
    sym.kind = kind_of(s->getType());
    Symbol* made = L.add_symbol(std::move(sym));
    symbol_of[s] = made;
    if (made->kind != Symbol::Kind::Subtable) continue;
    const auto* st = static_cast<const ghidra::SubtableSymbol*>(s);
    Table t;
    t.symbol = made;
    t.id = made->id;
    t.name = made->name;
    Table* table = L.add_table(std::move(t));
    made->table = table;
    for (int i = 0; i < st->getNumConstructors(); ++i) {
      const ghidra::Constructor* gc = st->getConstructor(static_cast<ghidra::uintm>(i));
      Constructor c;
      c.table = table;
      c.id = static_cast<int>(gc->getId());
      Constructor* mc = L.add_constructor(std::move(c));
      table->constructors.push_back(mc);
      constructor_of[gc] = mc;
    }
  }

  const std::function<const Expr*(const ghidra::PatternExpression*)> expr = [&](const ghidra::PatternExpression* e) -> const Expr* {
    if (e == nullptr) return nullptr;
    if (const auto it = expr_of.find(e); it != expr_of.end()) return it->second;
    Expr x;
    using K = Expr::Kind;
    const auto binary = [&](K k, const ghidra::BinaryExpression* b) {
      x.kind = k;
      x.left = expr(b->getLeft());
      x.right = expr(b->getRight());
    };
    if (const auto* tf = dynamic_cast<const ghidra::TokenField*>(e)) {
      x.kind = K::TokenField;
      x.bit_start = tf->getBitStart();
      x.bit_end = tf->getBitEnd();
      x.byte_start = tf->getByteStart();
      x.byte_end = tf->getByteEnd();
      x.shift = tf->getShift();
      x.sign_bit = tf->hasSignbit();
      x.big_endian = tf->isBigEndian();
    } else if (const auto* cf = dynamic_cast<const ghidra::ContextField*>(e)) {
      x.kind = K::ContextField;
      x.bit_start = cf->getStartBit();
      x.bit_end = cf->getEndBit();
      x.byte_start = cf->getStartByte();
      x.byte_end = cf->getEndByte();
      x.shift = cf->getShift();
      x.sign_bit = cf->getSignBit();
      x.big_endian = true;
    } else if (const auto* cv = dynamic_cast<const ghidra::ConstantValue*>(e)) {
      x.kind = K::Constant;
      x.value = static_cast<std::int64_t>(cv->getConstant());
    } else if (dynamic_cast<const ghidra::StartInstructionValue*>(e) != nullptr) {
      x.kind = K::StartInstruction;
    } else if (dynamic_cast<const ghidra::EndInstructionValue*>(e) != nullptr) {
      x.kind = K::EndInstruction;
    } else if (dynamic_cast<const ghidra::Next2InstructionValue*>(e) != nullptr) {
      x.kind = K::Next2Instruction;
    } else if (const auto* ov = dynamic_cast<const ghidra::OperandValue*>(e)) {
      x.kind = K::OperandValue;
      x.operand = ov->getIndex();
      const auto it = constructor_of.find(ov->getConstructor());
      x.constructor = it != constructor_of.end() ? it->second : nullptr;
      if (x.constructor == nullptr) problem = "an operand value of a constructor in no table";
    } else if (const auto* b1 = dynamic_cast<const ghidra::PlusExpression*>(e)) {
      binary(K::Plus, b1);
    } else if (const auto* b2 = dynamic_cast<const ghidra::SubExpression*>(e)) {
      binary(K::Sub, b2);
    } else if (const auto* b3 = dynamic_cast<const ghidra::MultExpression*>(e)) {
      binary(K::Mult, b3);
    } else if (const auto* b4 = dynamic_cast<const ghidra::LeftShiftExpression*>(e)) {
      binary(K::LeftShift, b4);
    } else if (const auto* b5 = dynamic_cast<const ghidra::RightShiftExpression*>(e)) {
      binary(K::RightShift, b5);
    } else if (const auto* b6 = dynamic_cast<const ghidra::AndExpression*>(e)) {
      binary(K::And, b6);
    } else if (const auto* b7 = dynamic_cast<const ghidra::OrExpression*>(e)) {
      binary(K::Or, b7);
    } else if (const auto* b8 = dynamic_cast<const ghidra::XorExpression*>(e)) {
      binary(K::Xor, b8);
    } else if (const auto* b9 = dynamic_cast<const ghidra::DivExpression*>(e)) {
      binary(K::Div, b9);
    } else if (const auto* u1 = dynamic_cast<const ghidra::MinusExpression*>(e)) {
      x.kind = K::Minus;
      x.left = expr(u1->getUnary());
    } else if (const auto* u2 = dynamic_cast<const ghidra::NotExpression*>(e)) {
      x.kind = K::Not;
      x.left = expr(u2->getUnary());
    } else {
      problem = "a pattern expression of a kind the assembler doesn't know";
      x.kind = K::Constant;
    }
    const Expr* made = L.add_expr(x);
    expr_of[e] = made;
    return made;
  };

  // Symbols' tables and expressions.
  for (const auto& [gs, sym] : symbol_of) {
    switch (sym->kind) {
      case Symbol::Kind::VarnodeList: {
        const auto* vl = static_cast<const ghidra::VarnodeListSymbol*>(gs);
        for (const ghidra::VarnodeSymbol* v : vl->getVarnodeTable()) sym->varnodes.push_back(v != nullptr ? std::optional(v->getName()) : std::nullopt);
        sym->pattern = expr(vl->getPatternValue());
        break;
      }
      case Symbol::Kind::Name: {
        const auto* ns = static_cast<const ghidra::NameSymbol*>(gs);
        sym->names = ns->getNameTable();
        sym->pattern = expr(ns->getPatternValue());
        break;
      }
      case Symbol::Kind::ValueMap: {
        const auto* vm = static_cast<const ghidra::ValueMapSymbol*>(gs);
        for (const ghidra::intb v : vm->getMap()) sym->values.push_back(static_cast<std::int64_t>(v));
        sym->pattern = expr(vm->getPatternValue());
        break;
      }
      case Symbol::Kind::Value:
      case Symbol::Kind::Context: sym->pattern = expr(static_cast<const ghidra::ValueSymbol*>(gs)->getPatternValue()); break;
      case Symbol::Kind::Varnode:
      case Symbol::Kind::Start:
      case Symbol::Kind::End:
      case Symbol::Kind::Next2: sym->pattern = expr(static_cast<const ghidra::TripleSymbol*>(gs)->getPatternExpression()); break;
      default: break;
    }
  }

  // Pass 2: constructors.
  for (const auto& [gc, c] : constructor_of) {
    c->min_length = gc->getMinimumLength();
    c->line = gc->getLineno();
    c->file = sb.getSourceFileName(gc->getSrcIndex());
    c->pieces = gc->getPrintPieces();
    c->first_whitespace = gc->getFirstWhitespace();
    c->flowthru = gc->getFlowthruIndex();
    for (int i = 0; i < gc->getNumOperands(); ++i) {
      const ghidra::OperandSymbol* gop = gc->getOperand(i);
      Operand op;
      op.index = gop->getIndex();
      op.name = gop->getName();
      op.symbol_id = static_cast<int>(gop->getId());
      op.rel_offset = static_cast<int>(gop->getRelativeOffset());
      op.offset_base = gop->getOffsetBase();
      op.min_length = gop->getMinimumLength();
      if (const ghidra::TripleSymbol* def = gop->getDefiningSymbol()) {
        const auto it = symbol_of.find(def);
        op.defining = it != symbol_of.end() ? it->second : nullptr;
      }
      op.expression = expr(gop->getDefiningExpression());
      if (op.index != i) problem = "a constructor's operands out of order";
      c->operands.push_back(std::move(op));
    }
    for (const ghidra::ContextChange* ch : gc->getContextChanges()) {
      ContextChange change;
      if (const auto* cop = dynamic_cast<const ghidra::ContextOp*>(ch)) {
        change.place = {cop->getWordIndex(), static_cast<std::int32_t>(cop->getMask()), cop->getShift()};
        change.expression = expr(cop->getPatternExpression());
      } else {
        change.op = false;
        // A commit's word and bits (InputContextScraper's: what isn't input context).
        if (const auto* cc = dynamic_cast<const ghidra::ContextCommit*>(ch)) change.place = {cc->getWordIndex(), static_cast<std::int32_t>(cc->getMask()), 0};
      }
      c->changes.push_back(change);
    }
    if (const ghidra::ConstructTpl* templ = gc->getTempl(); templ != nullptr && templ->getResult() != nullptr) {
      const ghidra::HandleTpl* h = templ->getResult();
      Export ex;
      const ghidra::ConstTpl& ptr = h->getPtrOffset();
      ex.handle_index = ptr.getType() == ghidra::ConstTpl::handle ? ptr.getHandleIndex() : 0;
      const ghidra::ConstTpl& sp = h->getSpace();
      if (sp.getType() == ghidra::ConstTpl::spaceid && sp.getSpace() != nullptr) {
        const ghidra::AddrSpace* as = sp.getSpace();
        ex.space = spaces.find(as->getName());
        if (as->getType() == ghidra::IPTR_CONSTANT) {
          const ghidra::ConstTpl& size = h->getSize();
          ex.size_bits = size.getType() == ghidra::ConstTpl::real ? static_cast<int>(static_cast<std::int32_t>(size.getReal()) * 8) : 0;
        } else {
          ex.size_bits = ex.space != nullptr ? ex.space->bits : static_cast<int>(as->getAddrSize() * 8);
        }
      }
      c->exported = ex;
    }
  }

  // The tables' decision trees, flattened as SleighSubtableTraversal visits them.
  for (const auto& [gs, sym] : symbol_of) {
    if (sym->kind != Symbol::Kind::Subtable) continue;
    auto* table = const_cast<Table*>(sym->table);
    const std::function<void(const ghidra::DecisionNode*)> visit = [&](const ghidra::DecisionNode* node) {
      if (node == nullptr) return;
      for (const auto& [dp, ct] : node->getPatterns()) {
        Table::Pair pair;
        if (const ghidra::PatternBlock* b = dp->getBlockFor(false)) pair.pattern.instruction = sla_block(*b);
        if (const ghidra::PatternBlock* b = dp->getBlockFor(true)) pair.pattern.context = sla_block(*b);
        const auto it = constructor_of.find(ct);
        pair.constructor = it != constructor_of.end() ? it->second : nullptr;
        if (pair.constructor != nullptr) table->traversal.push_back(std::move(pair));
      }
      for (int i = 0; i < node->getNumChildren(); ++i) visit(node->getChild(i));
    };
    visit(static_cast<const ghidra::SubtableSymbol*>(gs)->getDecisionNode());
  }

  // What Java's model adds: memory-mapped registers as labels, the context register.
  for (const program::Register& r : registers.all()) {
    if (r.space == nullptr || r.space->type == program::SpaceType::Register || r.context) continue;
    L.labels_.push_back({r.name, r.space, r.offset});
  }
  for (const program::Register& r : registers.all()) {
    if (r.context && registers.is_base(r)) {
      L.context_bytes_ = r.min_bytes();
      break;
    }
  }
  for (const program::ContextDefault& d : pspec_defaults) {
    if (d.reg == nullptr || !d.reg->context) continue;
    const std::vector<std::uint8_t>& bytes = d.value.bytes();
    const std::size_t half = bytes.size() / 2;
    std::vector<std::int8_t> mask(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(half));
    std::vector<std::int8_t> vals(bytes.begin() + static_cast<std::ptrdiff_t>(half), bytes.end());
    L.defaults_.push_back({PatternBlock::from_mask_and_vals(std::move(mask), std::move(vals)), d.space, d.first, d.last});
  }
  if (!problem.empty()) return fail(Errc::Unsupported, "Can't read the language for the assembler: " + problem);
  L.finish();
  return out;
}

Result<std::unique_ptr<Language>> Language::open(const lang::LanguageDescription& language) {
  auto sleigh = lang::SleighDisassembler::open(language);
  if (!sleigh) return std::unexpected(sleigh.error());
  auto pspec = lang::read_processor_spec(language.processor_spec);
  if (!pspec) return std::unexpected(pspec.error());
  auto factory = program::AddressFactory::build((*sleigh)->spaces(), (*sleigh)->default_space(),
                                                pspec->segmented ? std::string_view(pspec->segmented->space) : std::string_view{}, language.truncated_spaces,
                                                pspec->segmented && pspec->segmented->type == "protected");
  if (!factory) return std::unexpected(factory.error());
  auto registers = program::RegisterModel::build((*sleigh)->registers(), *pspec, **factory);
  if (!registers) return std::unexpected(registers.error());
  auto defaults = program::resolve_context_defaults(*registers, **factory, pspec->context);
  if (!defaults) return std::unexpected(defaults.error());
  std::shared_ptr<const lang::SleighDisassembler> s(std::move(*sleigh));
  std::shared_ptr<const program::AddressFactory> f(std::move(*factory));
  auto r = std::make_shared<const program::RegisterModel>(std::move(*registers));
  auto out = build(*s, *f, *r, *defaults);
  if (!out) return out;
  (*out)->owned_ = {s, f, r};
  return out;
}

}  // namespace geryon::assembler
