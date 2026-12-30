#include "geryon/asm/model.hh"

#include <algorithm>
#include <sstream>

#include "geryon/program/address.hh"

namespace geryon::assembler {

namespace {

std::string java_hex(std::int64_t v) {
  std::ostringstream o;
  o << std::hex << static_cast<std::uint64_t>(v);
  return o.str();
}

std::string_view op_text(Expr::Kind k) {
  switch (k) {
    case Expr::Kind::Plus: return " + ";
    case Expr::Kind::Sub: return " - ";
    case Expr::Kind::Mult: return " * ";
    case Expr::Kind::Div: return " / ";
    case Expr::Kind::LeftShift: return " << ";
    case Expr::Kind::RightShift: return " >> ";
    case Expr::Kind::And: return " & ";
    case Expr::Kind::Or: return " | ";
    case Expr::Kind::Xor: return " $xor ";
    default: return " ? ";
  }
}

}  // namespace

std::int64_t Expr::max_value() const {
  // TokenField/ContextField.maxValue: ~((-1 << (end - start)) << 1).
  const int width = kind == Kind::TokenField ? bit_end - bit_start : bit_end - bit_start;
  return ~jshl(jshl(-1, width), 1);
}

FieldPlace Expr::place() const { return {byte_start, byte_end, shift, max_value(), kind == Kind::TokenField ? big_endian : true}; }

std::string Expr::str() const {
  switch (kind) {
    case Kind::TokenField: {
      std::string s = "[ins(" + std::to_string(bit_start) + "," + std::to_string(bit_end) + ")";
      if (sign_bit) s += ", signed";
      if (big_endian) s += ", bigendian";
      s += ", bytes " + std::to_string(byte_start) + "-" + std::to_string(byte_end);
      s += ", shift=" + std::to_string(shift) + "]";
      return s;
    }
    case Kind::ContextField: {
      std::string s = "[ctx(" + std::to_string(bit_start) + "," + std::to_string(bit_end) + ")";
      if (sign_bit) s += ", signed";
      s += ", bytes " + std::to_string(byte_start) + "-" + std::to_string(byte_end);
      s += ", shift=" + std::to_string(shift) + "]";
      return s;
    }
    case Kind::Constant: return "0x" + java_hex(value);
    case Kind::OperandValue: {
      const Operand& sym = constructor->operands[static_cast<std::size_t>(operand)];
      std::string s = "[opval:" + sym.name;
      const Expr* e = sym.expression;
      if (e != nullptr) {
        s += " exp ";
      } else if (sym.defining != nullptr) {
        s += " sym ";
        e = sym.defining->pattern;
      } else {
        return s + "]";
      }
      // A table's getPatternExpression throws in Java; it has none here.
      s += e != nullptr ? e->str() : "null";
      return s + "]";
    }
    case Kind::StartInstruction: return "[inst_start]";
    case Kind::EndInstruction: return "[inst_next]";
    case Kind::Next2Instruction: return "[inst_next2]";
    case Kind::Minus: return "-(" + left->str() + ")";
    case Kind::Not: return "~(" + left->str() + ")";
    default: return "(" + left->str() + std::string(op_text(kind)) + right->str() + ")";
  }
}

bool expr_equals(const Expr& a, const Expr& b) {
  if (a.kind != b.kind) return false;
  switch (a.kind) {
    case Expr::Kind::TokenField:
      return a.bit_start == b.bit_start && a.bit_end == b.bit_end && a.sign_bit == b.sign_bit && a.big_endian == b.big_endian;
    case Expr::Kind::ContextField: return a.bit_start == b.bit_start && a.bit_end == b.bit_end && a.sign_bit == b.sign_bit;
    case Expr::Kind::Constant: return a.value == b.value;
    case Expr::Kind::OperandValue:
      return a.operand == b.operand && a.constructor != nullptr && b.constructor != nullptr && a.constructor->compare(*b.constructor) == 0;
    case Expr::Kind::StartInstruction:
    case Expr::Kind::EndInstruction:
    case Expr::Kind::Next2Instruction: return true;
    case Expr::Kind::Minus:
    case Expr::Kind::Not: return expr_equals(*a.left, *b.left);
    default: return expr_equals(*a.left, *b.left) && expr_equals(*a.right, *b.right);
  }
}

std::string ContextChange::str() const {
  if (!op) return "commit";
  std::string s = "ctx&";
  for (int i = 0; i < place.word; ++i) s += "SS:SS:SS:SS:";
  s += mask_hex(static_cast<std::int64_t>(place.mask), 8, false, 2, ":");
  s += " := ";
  s += expression != nullptr ? expression->str() : "null";
  s += "( << " + std::to_string(place.shift) + ")";
  return s;
}

std::vector<int> Constructor::ops_print_order() const {
  std::vector<int> out;
  if (first_whitespace == -1) return out;
  for (std::size_t i = static_cast<std::size_t>(first_whitespace) + 1; i < pieces.size(); ++i) {
    if (!pieces[i].empty() && pieces[i][0] == '\n') out.push_back(pieces[i][1] - 'A');
  }
  return out;
}

int Constructor::compare(const Constructor& that) const {
  if (const int r = id - that.id; r != 0) return r;
  return table->id - that.table->id;
}

Expr* Language::add_expr(Expr e) { return &exprs_.emplace_back(e); }
Symbol* Language::add_symbol(Symbol s) { return &symbol_store_.emplace_back(std::move(s)); }
Table* Language::add_table(Table t) { return &table_store_.emplace_back(std::move(t)); }
Constructor* Language::add_constructor(Constructor c) { return &constructor_store_.emplace_back(std::move(c)); }

void Language::finish() {
  symbols_.clear();
  for (const Symbol& s : symbol_store_) symbols_.push_back(&s);
  std::ranges::stable_sort(symbols_, {}, &Symbol::id);
  tables_.clear();
  tables_by_name_.clear();
  tables_by_id_.clear();
  for (const Table& t : table_store_) {
    tables_.push_back(&t);
    tables_by_name_.emplace(t.name, &t);
    tables_by_id_.emplace(t.id, &t);
  }
  std::ranges::stable_sort(tables_, {}, &Table::id);
}

const Table* Language::table(std::string_view name) const {
  const auto it = tables_by_name_.find(name);
  return it == tables_by_name_.end() ? nullptr : it->second;
}

const Table* Language::table_by_symbol_id(int id) const {
  const auto it = tables_by_id_.find(id);
  return it == tables_by_id_.end() ? nullptr : it->second;
}

std::optional<PatternBlock> Language::default_context(const program::AddressSpace* space, std::optional<std::uint64_t> offset) const {
  if (context_bytes_ == 0) return PatternBlock::nop();
  std::optional<PatternBlock> ctx = PatternBlock::from_length(context_bytes_);
  for (const Default& d : defaults_) {
    // With an address, only the ranges holding it (Address.compareTo: the same space).
    if (offset && (d.space != space || *offset < d.first || *offset > d.last)) continue;
    ctx = ctx->combine(d.block);
    if (!ctx) return std::nullopt;
  }
  return ctx;
}

namespace {

std::string kind_name(Symbol::Kind k) {
  switch (k) {
    case Symbol::Kind::Subtable: return "subtable";
    case Symbol::Kind::VarnodeList: return "varnodelist";
    case Symbol::Kind::Varnode: return "varnode";
    case Symbol::Kind::ValueMap: return "valuemap";
    case Symbol::Kind::Name: return "name";
    case Symbol::Kind::Value: return "value";
    case Symbol::Kind::Context: return "context";
    case Symbol::Kind::Operand: return "operand";
    case Symbol::Kind::Start: return "start";
    case Symbol::Kind::End: return "end";
    case Symbol::Kind::Next2: return "next2";
    case Symbol::Kind::UserOp: return "userop";
    case Symbol::Kind::Other: break;
  }
  return "other";
}

/// A piece of display text with its controls visible.
std::string shown(std::string_view s) {
  std::string out = "\"";
  for (const char c : s) {
    if (c == '\n') {
      out += "\\n";
    } else if (c == '\t') {
      out += "\\t";
    } else if (c == '"' || c == '\\') {
      out += '\\';
      out += c;
    } else {
      out += c;
    }
  }
  return out + "\"";
}

}  // namespace

std::string Language::dump() const {
  std::ostringstream o;
  o << "context_bytes " << context_bytes_ << "\n";
  for (const Symbol* s : symbols_) {
    o << "symbol " << s->id << " " << kind_name(s->kind) << " " << s->name << "\n";
    if (s->kind == Symbol::Kind::VarnodeList) {
      o << "  varnodes";
      for (const auto& v : s->varnodes) o << " " << (v ? *v : std::string("_"));
      o << "\n";
    }
    if (s->kind == Symbol::Kind::Name) {
      o << "  names";
      for (const std::string& n : s->names) o << " " << shown(n);
      o << "\n";
    }
    if (s->kind == Symbol::Kind::ValueMap) {
      o << "  values";
      for (const std::int64_t v : s->values) o << " " << v;
      o << "\n";
    }
    if (s->pattern != nullptr) o << "  pattern " << s->pattern->str() << "\n";
  }
  for (const Table* t : tables_) {
    o << "table " << t->id << " " << t->name << " " << t->constructors.size() << "\n";
    for (const Constructor* c : t->constructors) {
      o << " constructor " << c->id << " min=" << c->min_length << " loc=" << c->loc() << " fw=" << c->first_whitespace << " flow=" << c->flowthru << "\n";
      o << "  pieces";
      for (const std::string& p : c->pieces) o << " " << shown(p);
      o << "\n";
      for (const Operand& op : c->operands) {
        o << "  operand " << op.index << " " << op.name << " rel=" << op.rel_offset << " base=" << op.offset_base << " min=" << op.min_length
          << " sym=" << (op.defining != nullptr ? kind_name(op.defining->kind) + ":" + op.defining->name : std::string("-"))
          << " exp=" << (op.expression != nullptr ? op.expression->str() : std::string("-")) << "\n";
      }
      for (const ContextChange& ch : c->changes) o << "  change " << ch.str() << "\n";
      if (c->exported) {
        o << "  export idx=" << c->exported->handle_index << " bits=" << c->exported->size_bits
          << " space=" << (c->exported->space != nullptr ? c->exported->space->name : std::string("-")) << "\n";
      }
    }
    for (const Table::Pair& p : t->traversal) {
      const std::optional<PatternBlock> ins = PatternBlock::from_pattern(p.pattern.block(false), p.constructor->min_length);
      const std::optional<PatternBlock> ctx = PatternBlock::from_pattern(p.pattern.block(true), 0);
      o << " pattern " << p.constructor->id << " ins=" << (ins ? ins->str() : std::string("null")) << " ctx=" << (ctx ? ctx->str() : std::string("null")) << "\n";
    }
  }
  std::vector<std::string> labels;
  for (const LanguageLabel& l : labels_) {
    std::ostringstream line;
    line << "label " << l.name << " " << l.space->name << ":" << std::hex << l.offset;
    labels.push_back(line.str());
  }
  std::ranges::sort(labels);
  for (const std::string& l : labels) o << l << "\n";
  const std::optional<PatternBlock> ctx = default_context();
  o << "default " << (ctx ? ctx->str() : std::string("null")) << "\n";
  return o.str();
}

}  // namespace geryon::assembler
