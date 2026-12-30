#include "geryon/bindiff/binexport.hh"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <tuple>

#include "binexport2.pb.h"
#include "geryon/analysis/flow_graph.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/registers.hh"
#include "geryon/program/symbols.hh"

namespace geryon::bindiff {

namespace {

using program::Address;
using Expr = BinExport2::Expression;

/// Meta's architecture_name, as BinExport names them ("x86-64", "ARM-32" …): the language's
/// processor and size.
[[nodiscard]] std::string architecture(const program::Program& p) {
  std::vector<std::string> parts;
  std::stringstream in(p.language_id());
  for (std::string part; std::getline(in, part, ':');) parts.push_back(part);
  std::string processor = parts.empty() ? "unknown" : parts[0];
  const std::string size = parts.size() > 2 ? parts[2] : std::to_string(p.pointer_size() * 8);
  if (processor == "AARCH64") processor = "ARM";
  return processor + "-" + size;
}

[[nodiscard]] bool default_name(const std::string& name) {
  for (const std::string_view prefix : {"FUN_", "thunk_FUN_", "LAB_", "SUB_"}) {
    if (name.starts_with(prefix)) return true;
  }
  return false;
}

/// A token of an operand, as the listing prints it.
struct Token {
  enum Kind { Register, Immediate, Symbol, Size, Open, Close, Operator } kind = Symbol;
  std::string text;
  std::uint64_t value = 0;
};

class Writer {
 public:
  Writer(listing::ListingModel& m, const BinExportOptions& options) : m_(m), options_(options) {}

  Result<std::string> run() {
    gather();
    instructions();
    blocks_and_graphs();
    call_graph();
    sections_and_libraries();
    meta();
    std::string out;
    if (!out_.SerializeToString(&out)) return fail(Errc::Internal, "the BinExport2 message didn't serialize");
    return out;
  }

 private:
  struct Graph {
    const program::Function* function = nullptr;
    analysis::FlowGraph g;
  };

  /// Each function's flow graph, and every instruction they hold.
  void gather() {
    for (const program::Function& f : m_.functions().all()) {
      if (f.external || f.symbol == nullptr) continue;
      auto g = analysis::function_flow_graph(m_, f);
      if (!g || g->graph.size() == 0) {
        bare_.push_back(&f);
        continue;
      }
      for (const analysis::CodeBlock& b : g->blocks) {
        const auto& all = m_.instruction_reader().all();
        for (auto it = all.lower_bound(b.first); it != all.end() && it->first.space == b.first.space && it->first <= b.last; ++it) addresses_.insert(it->first);
      }
      graphs_.push_back({&f, std::move(*g)});
    }
  }

  [[nodiscard]] int string_index(const std::string& s) {
    const auto [it, made] = strings_.try_emplace(s, static_cast<int>(strings_.size()));
    if (made) out_.add_string_table(s);
    return it->second;
  }

  [[nodiscard]] int expression(Expr::Type type, const std::string& symbol, std::uint64_t immediate, int parent) {
    const auto key = std::tuple(static_cast<int>(type), symbol, immediate, parent);
    const auto [it, made] = expressions_.try_emplace(key, out_.expression_size());
    if (made) {
      Expr* e = out_.add_expression();
      if (type != Expr::IMMEDIATE_INT) e->set_type(type);
      if (!symbol.empty()) e->set_symbol(symbol);
      if (immediate != 0) e->set_immediate(immediate);
      if (parent >= 0) e->set_parent_index(parent);
    }
    return it->second;
  }

  [[nodiscard]] static std::vector<Token> tokens(const std::vector<program::OpObject>& objects) {
    std::vector<Token> out;
    // Characters that aren't punctuation make words ("qword ptr" comes a character at a time).
    std::string word;
    const auto flush = [&]() {
      while (!word.empty() && word.back() == ' ') word.pop_back();
      while (!word.empty() && word.front() == ' ') word.erase(word.begin());
      if (!word.empty()) {
        const bool size = word.ends_with(" ptr") || word == "byte" || word == "word" || word == "dword" || word == "qword" || word == "tword" || word == "xmmword";
        out.push_back({size ? Token::Size : Token::Symbol, word, 0});
      }
      word.clear();
    };
    for (const program::OpObject& o : objects) {
      if (o.kind == program::OpObject::Kind::Char && o.ch != '[' && o.ch != ']' && o.ch != '(' && o.ch != ')' && o.ch != '+' && o.ch != '-' && o.ch != '*' &&
          o.ch != ',' && o.ch != ':' && o.ch != '#') {
        word.push_back(o.ch);
        continue;
      }
      if (o.kind == program::OpObject::Kind::Text) {
        word += o.text;
        continue;
      }
      flush();
      switch (o.kind) {
        case program::OpObject::Kind::Register:
          if (o.reg != nullptr) out.push_back({Token::Register, o.reg->name, 0});
          break;
        case program::OpObject::Kind::Scalar:
          out.push_back({Token::Immediate, {}, static_cast<std::uint64_t>(o.scalar.value)});
          break;
        case program::OpObject::Kind::Address:
          out.push_back({Token::Immediate, {}, o.address.offset});
          break;
        case program::OpObject::Kind::Char:
          if (o.ch == '[' || o.ch == '(') out.push_back({Token::Open, std::string(1, o.ch), 0});
          else if (o.ch == ']' || o.ch == ')') out.push_back({Token::Close, std::string(1, o.ch), 0});
          else if (o.ch != '#') out.push_back({Token::Operator, std::string(1, o.ch), 0});
          break;
        default: break;
      }
    }
    flush();
    return out;
  }

  /// A leaf for a token under `parent`.
  [[nodiscard]] int leaf(const Token& t, int parent, bool negative) {
    if (t.kind == Token::Register) return expression(Expr::REGISTER, t.text, 0, parent);
    if (t.kind == Token::Immediate) return expression(Expr::IMMEDIATE_INT, {}, negative ? ~t.value + 1 : t.value, parent);
    return expression(Expr::SYMBOL, t.text, 0, parent);
  }

  /// Terms joined by operators, under `parent`: one leaf, or an operator over them.
  void sum(const std::vector<Token>& ts, int parent, std::vector<int>& order) {
    if (ts.size() == 1) {
      order.push_back(leaf(ts.front(), parent, false));
      return;
    }
    std::string op;
    for (const Token& t : ts) {
      if (t.kind == Token::Operator && t.text != "-") {
        op = t.text;
        break;
      }
    }
    if (op.empty()) op = "+";
    const int node = expression(Expr::OPERATOR, op, 0, parent);
    order.push_back(node);
    bool negative = false;
    for (const Token& t : ts) {
      if (t.kind == Token::Operator) {
        negative = t.text == "-";
        continue;
      }
      order.push_back(leaf(t, node, negative));
      negative = false;
    }
  }

  /// An operand's expressions as one tree, in the order they're shown: a size prefix over a
  /// dereference over a sum, as far as the operand has them. What doesn't fit is one symbol.
  [[nodiscard]] int operand(const program::Instruction& i, std::size_t index) {
    std::vector<Token> ts = index < i.operands.size() ? tokens(i.operands[index]) : std::vector<Token>();
    std::vector<int> order;
    const auto whole = [&]() {
      order.clear();
      std::string text = i.default_operand(index);
      order.push_back(expression(Expr::SYMBOL, text.empty() ? "?" : text, 0, -1));
    };
    if (ts.empty()) {
      whole();
    } else {
      int parent = -1;
      std::size_t at = 0;
      if (ts[0].kind == Token::Size) {
        parent = expression(Expr::SIZE_PREFIX, ts[0].text, 0, -1);
        order.push_back(parent);
        at = 1;
      }
      std::vector<Token> rest(ts.begin() + static_cast<std::ptrdiff_t>(at), ts.end());
      const auto open = std::ranges::find_if(rest, [](const Token& t) { return t.kind == Token::Open; });
      const auto close = std::ranges::find_if(rest, [](const Token& t) { return t.kind == Token::Close; });
      if (open != rest.end() && close != rest.end() && open < close && open == rest.begin() && close + 1 == rest.end() && close - open > 1) {
        const int deref = expression(Expr::DEREFERENCE, open->text, 0, parent);
        order.push_back(deref);
        sum(std::vector<Token>(open + 1, close), deref, order);
      } else if (rest.size() >= 4 && rest[1].kind == Token::Open && rest.back().kind == Token::Close && rest[0].kind != Token::Open &&
                 std::count_if(rest.begin(), rest.end(), [](const Token& t) { return t.kind == Token::Open; }) == 1) {
        // A displacement before its base in parentheses, "0x10(s8)": the sum of both, dereferenced.
        const int deref = expression(Expr::DEREFERENCE, rest[1].text, 0, parent);
        order.push_back(deref);
        std::vector<Token> terms(rest.begin() + 2, rest.end() - 1);
        terms.push_back({Token::Operator, "+", 0});
        terms.push_back(rest[0]);
        sum(terms, deref, order);
      } else if (!rest.empty() && std::ranges::none_of(rest, [](const Token& t) { return t.kind == Token::Open || t.kind == Token::Close; })) {
        if (rest.size() == 1 && parent < 0) {
          order.push_back(leaf(rest.front(), -1, false));
        } else {
          sum(rest, parent, order);
        }
      } else {
        whole();
      }
    }
    const auto [it, made] = operands_.try_emplace(order, out_.operand_size());
    if (made) {
      BinExport2::Operand* o = out_.add_operand();
      for (const int e : order) o->add_expression_index(e);
    }
    return it->second;
  }

  [[nodiscard]] std::shared_ptr<const program::Instruction> decode(Address at) {
    const auto* stored = m_.instruction_reader().find(at);
    if (stored == nullptr) return nullptr;
    auto i = m_.instruction_reader().view(*stored);
    return i ? *i : nullptr;
  }

  void instructions() {
    // Mnemonics by how often they're used, the most common first: index 0 is the default.
    std::map<std::string, int> counts;
    std::map<Address, std::shared_ptr<const program::Instruction>> decoded;
    for (const Address at : addresses_) {
      auto i = decode(at);
      if (i == nullptr) continue;
      ++counts[i->mnemonic];
      decoded.emplace(at, std::move(i));
    }
    std::vector<std::pair<std::string, int>> by_count(counts.begin(), counts.end());
    std::ranges::stable_sort(by_count, [](const auto& a, const auto& b) { return a.second > b.second; });
    for (const auto& [name, n] : by_count) {
      mnemonics_[name] = out_.mnemonic_size();
      out_.add_mnemonic()->set_name(name);
    }
    std::optional<Address> next;
    for (const auto& [at, i] : decoded) {
      const int index = out_.instruction_size();
      index_[at] = index;
      BinExport2::Instruction* x = out_.add_instruction();
      if (!next || *next != at) x->set_address(at.offset);
      if (const int mn = mnemonics_[i->mnemonic]; mn != 0) x->set_mnemonic_index(mn);
      for (std::size_t op = 0; op < i->operands.size(); ++op) x->add_operand_index(operand(*i, op));
      const std::vector<std::uint8_t> bytes = m_.bytes(at, i->length);
      x->set_raw_bytes(std::string(bytes.begin(), bytes.end()));
      next = Address{at.space, at.offset + static_cast<std::uint64_t>(std::max(1, i->length))};
      references(at, index, *x);
      comments(at, index, *x);
    }
  }

  /// Call targets, string and data references from an instruction.
  void references(Address at, int index, BinExport2::Instruction& x) {
    const auto it = m_.references().from().find(at);
    if (it == m_.references().from().end()) return;
    for (const program::Reference& r : it->second) {
      if (!r.to.valid() || !r.to.space->is_memory()) continue;
      const std::string type = m_.ref_type_name(r.type);
      if (type.find("CALL") != std::string::npos) {
        if (m_.function_at(r.to) != nullptr) {
          x.add_call_target(r.to.offset);
          calls_.emplace_back(at, r.to);
        }
        continue;
      }
      if (type.find("JUMP") != std::string::npos || type == "FALL_THROUGH" || m_.is_instruction(r.to)) continue;
      // A string the operand refers to: its text in the string table.
      if (const auto data = m_.defined_data().find(r.to); data != m_.defined_data().end()) {
        const program::DataTypeRecord* t = m_.types().find(data->second.type);
        const std::string_view cls = t != nullptr && t->builtin != nullptr ? std::string_view(t->builtin->class_name) : std::string_view();
        if (cls.find("String") != std::string_view::npos && r.op >= 0) {
          std::vector<std::uint8_t> bytes = m_.bytes(r.to, std::min(data->second.length, 4096));
          if (const auto nul = std::ranges::find(bytes, 0); nul != bytes.end()) bytes.erase(nul, bytes.end());
          BinExport2::Reference* s = out_.add_string_reference();
          s->set_instruction_index(index);
          if (r.op != 0) s->set_instruction_operand_index(r.op);
          s->set_string_table_index(string_index(std::string(bytes.begin(), bytes.end())));
          continue;
        }
      }
      BinExport2::DataReference* d = out_.add_data_reference();
      d->set_instruction_index(index);
      d->set_address(r.to.offset);
    }
  }

  void comments(Address at, int index, BinExport2::Instruction& x) {
    // CommentType's columns: EOL, PRE, POST, PLATE, REPEATABLE.
    const BinExport2::Comment::Type types[] = {BinExport2::Comment::DEFAULT, BinExport2::Comment::ANTERIOR, BinExport2::Comment::POSTERIOR,
                                                BinExport2::Comment::FUNCTION, BinExport2::Comment::DEFAULT};
    for (int kind = 0; kind < 5; ++kind) {
      const auto text = m_.comment_at(at, kind);
      if (!text || text->empty()) continue;
      BinExport2::Comment::Type type = types[kind];
      if (kind == 3 && m_.function_at(at) == nullptr) type = BinExport2::Comment::ANTERIOR;
      x.add_comment_index(out_.comment_size());
      BinExport2::Comment* c = out_.add_comment();
      c->set_instruction_index(index);
      c->set_string_table_index(string_index(*text));
      if (kind == 4) c->set_repeatable(true);
      if (type != BinExport2::Comment::DEFAULT) c->set_type(type);
    }
  }

  /// Each flow graph's blocks (each stored once) and edges; a back edge is one to a block that
  /// dominates its source.
  void blocks_and_graphs() {
    for (Graph& gr : graphs_) {
      const analysis::FlowGraph& g = gr.g;
      const std::size_t n = g.graph.size();
      std::vector<int> block_index(n, -1);
      for (std::size_t v = 0; v < n; ++v) {
        const analysis::CodeBlock& b = g.blocks[v];
        const auto first = index_.lower_bound(b.first);
        const auto last = index_.upper_bound(b.last);
        if (first == index_.end() || first == last) continue;
        std::vector<std::pair<int, int>> ranges;
        int begin = first->second, end = begin + 1;
        for (auto it = std::next(first); it != last; ++it) {
          if (it->second == end) {
            ++end;
            continue;
          }
          ranges.emplace_back(begin, end);
          begin = it->second;
          end = begin + 1;
        }
        ranges.emplace_back(begin, end);
        const auto [it, made] = blocks_.try_emplace(ranges, out_.basic_block_size());
        if (made) {
          BinExport2::BasicBlock* bb = out_.add_basic_block();
          for (const auto& [x, y] : ranges) {
            BinExport2::BasicBlock::IndexRange* r = bb->add_instruction_index();
            r->set_begin_index(x);
            if (y != x + 1) r->set_end_index(y);
          }
        }
        block_index[v] = it->second;
      }
      if (g.entry == graph::kNoVertex || block_index[g.entry] < 0) continue;
      // Dominators, iterated to a fixed point from the entry.
      std::vector<std::vector<bool>> dom(n, std::vector<bool>(n, true));
      dom[g.entry].assign(n, false);
      dom[g.entry][g.entry] = true;
      for (bool changed = true; changed;) {
        changed = false;
        for (std::size_t v = 0; v < n; ++v) {
          if (v == g.entry || g.graph.in(static_cast<graph::Vertex>(v)).empty()) continue;
          std::vector<bool> d(n, true);
          for (const graph::EdgeId e : g.graph.in(static_cast<graph::Vertex>(v))) {
            const auto& p = dom[g.graph.edge(e).from];
            for (std::size_t k = 0; k < n; ++k) d[k] = d[k] && p[k];
          }
          d[v] = true;
          if (d != dom[v]) {
            dom[v] = std::move(d);
            changed = true;
          }
        }
      }
      BinExport2::FlowGraph* fg = out_.add_flow_graph();
      std::vector<std::pair<Address, int>> sorted;
      for (std::size_t v = 0; v < n; ++v) {
        if (block_index[v] >= 0) sorted.emplace_back(g.blocks[v].first, block_index[v]);
      }
      std::ranges::sort(sorted);
      sorted.erase(std::unique(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) { return a.second == b.second; }), sorted.end());
      for (const auto& [a, b] : sorted) fg->add_basic_block_index(b);
      fg->set_entry_basic_block_index(block_index[g.entry]);
      for (graph::EdgeId e = 0; e < g.graph.edge_count(); ++e) {
        const graph::Edge& ed = g.graph.edge(e);
        if (block_index[ed.from] < 0 || block_index[ed.to] < 0) continue;
        const analysis::EdgeRole role = analysis::edge_role(g, e);
        if (role == analysis::EdgeRole::Call) continue;
        BinExport2::FlowGraph::Edge* x = fg->add_edge();
        x->set_source_basic_block_index(block_index[ed.from]);
        x->set_target_basic_block_index(block_index[ed.to]);
        if (role == analysis::EdgeRole::True) x->set_type(BinExport2::FlowGraph::Edge::CONDITION_TRUE);
        else if (role == analysis::EdgeRole::False) x->set_type(BinExport2::FlowGraph::Edge::CONDITION_FALSE);
        else if (role == analysis::EdgeRole::Computed) x->set_type(BinExport2::FlowGraph::Edge::SWITCH);
        if (dom[ed.from][ed.to]) x->set_is_back_edge(true);
      }
      for (std::size_t v = 0; v < n; ++v) {
        if (block_index[v] >= 0) graph_of_[gr.function->entry].insert(block_index[v]);
      }
    }
  }

  /// The call graph: a vertex for each function, by address; an edge for each call.
  void call_graph() {
    BinExport2::CallGraph* cg = out_.mutable_call_graph();
    // BinExport's addresses are offsets alone: the vertices by offset, loaded memory's first where
    // two spaces have one offset, and the second left out.
    std::vector<const program::Function*> functions;
    for (const program::Function& f : m_.functions().all()) {
      if (!f.external && f.symbol != nullptr && f.entry.space->is_memory()) functions.push_back(&f);
    }
    std::ranges::stable_sort(functions, [](const program::Function* a, const program::Function* b) {
      if (a->entry.offset != b->entry.offset) return a->entry.offset < b->entry.offset;
      return a->entry.space->is_loaded() && !b->entry.space->is_loaded();
    });
    functions.erase(std::unique(functions.begin(), functions.end(), [](const program::Function* a, const program::Function* b) { return a->entry.offset == b->entry.offset; }),
                    functions.end());
    std::map<Address, int> vertex;
    for (const program::Function* f : functions) {
      vertex[f->entry] = cg->vertex_size();
      BinExport2::CallGraph::Vertex* v = cg->add_vertex();
      v->set_address(f->entry.offset);
      const program::MemoryBlock* block = m_.program().block_at(f->entry);
      // An import: in a loader's EXTERNAL block, or outside loaded memory (a BPF helper's syscall).
      if ((block != nullptr && block->name == "EXTERNAL") || !f->entry.space->is_loaded()) v->set_type(BinExport2::CallGraph::Vertex::IMPORTED);
      else if (f->thunked) v->set_type(BinExport2::CallGraph::Vertex::THUNK);
      const std::string name = m_.symbols().name(*f->symbol);
      if (!default_name(name)) v->set_mangled_name(name);
    }
    // Each call's caller: the functions whose flow graphs hold the calling instruction.
    for (const auto& [from, to] : calls_) {
      const auto target = vertex.find(to);
      const auto at = index_.find(from);
      if (target == vertex.end() || at == index_.end()) continue;
      for (const auto& [entry, blocks] : graph_of_) {
        const auto caller = vertex.find(entry);
        if (caller == vertex.end()) continue;
        bool holds = false;
        for (const int b : blocks) {
          for (const auto& r : out_.basic_block(b).instruction_index()) {
            const int end = r.has_end_index() ? r.end_index() : r.begin_index() + 1;
            if (at->second >= r.begin_index() && at->second < end) holds = true;
          }
          if (holds) break;
        }
        if (!holds) continue;
        BinExport2::CallGraph::Edge* e = cg->add_edge();
        e->set_source_vertex_index(caller->second);
        e->set_target_vertex_index(target->second);
      }
    }
  }

  void sections_and_libraries() {
    for (const program::MemoryBlock& b : m_.program().blocks()) {
      if (b.length == 0 || !b.start.space->is_loaded()) continue;
      BinExport2::Section* s = out_.add_section();
      s->set_address(b.start.offset);
      s->set_size(b.length);
      if ((b.flags & 4) != 0) s->set_flag_r(true);
      if ((b.flags & 2) != 0) s->set_flag_w(true);
      if ((b.flags & 1) != 0) s->set_flag_x(true);
    }
    for (const program::Symbol& s : m_.symbols().all()) {
      if (m_.symbols().type_name(s) != "Library") continue;
      out_.add_library()->set_name(m_.symbols().name(s));
    }
  }

  void meta() {
    BinExport2::Meta* meta = out_.mutable_meta_information();
    std::string name = options_.executable_name;
    if (name.empty()) {
      const std::string location = m_.program().option("Program Information", "Executable Location").value_or("");
      name = location.empty() ? m_.program().name() : std::filesystem::path(location).filename().string();
    }
    meta->set_executable_name(name);
    std::string id = options_.executable_id;
    if (id.empty()) id = m_.program().option("Program Information", "Executable SHA256").value_or("");
    if (!id.empty()) meta->set_executable_id(id);
    meta->set_architecture_name(architecture(m_.program()));
    meta->set_timestamp(options_.timestamp.value_or(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count()));
  }

  listing::ListingModel& m_;
  const BinExportOptions& options_;
  BinExport2 out_;
  std::vector<Graph> graphs_;
  std::vector<const program::Function*> bare_;
  std::set<Address> addresses_;
  std::map<Address, int> index_;
  std::map<std::string, int> mnemonics_, strings_;
  std::map<std::tuple<int, std::string, std::uint64_t, int>, int> expressions_;
  std::map<std::vector<int>, int> operands_;
  std::map<std::vector<std::pair<int, int>>, int> blocks_;
  std::map<Address, std::set<int>> graph_of_;
  std::vector<std::pair<Address, Address>> calls_;
};

const char* vertex_type(int t) {
  switch (t) {
    case BinExport2::CallGraph::Vertex::LIBRARY: return "LIBRARY";
    case BinExport2::CallGraph::Vertex::IMPORTED: return "IMPORTED";
    case BinExport2::CallGraph::Vertex::THUNK: return "THUNK";
    case BinExport2::CallGraph::Vertex::INVALID: return "INVALID";
    default: return "NORMAL";
  }
}

}  // namespace

Result<std::string> binexport(listing::ListingModel& model, const BinExportOptions& options) {
  Writer w(model, options);
  return w.run();
}

Result<void> write_binexport(listing::ListingModel& model, const std::filesystem::path& out, const BinExportOptions& options) {
  auto bytes = binexport(model, options);
  if (!bytes) return std::unexpected(bytes.error());
  std::ofstream f(out, std::ios::binary | std::ios::trunc);
  if (!f) return fail(Errc::Io, "can't write " + out.string());
  f.write(bytes->data(), static_cast<std::streamsize>(bytes->size()));
  if (!f) return fail(Errc::Io, "can't write " + out.string());
  return {};
}

Result<BinExportFile> read_binexport(const std::string& bytes) {
  BinExport2 in;
  if (!in.ParseFromString(bytes)) return fail(Errc::Parse, "not a BinExport2 message");
  BinExportFile out;
  out.executable_name = in.meta_information().executable_name();
  out.executable_id = in.meta_information().executable_id();
  out.architecture = in.meta_information().architecture_name();
  out.timestamp = in.meta_information().timestamp();
  out.instructions = in.instruction_size();
  out.basic_blocks = in.basic_block_size();
  out.flow_graphs = in.flow_graph_size();
  out.call_edges = in.call_graph().edge_size();
  out.mnemonics = in.mnemonic_size();
  out.expressions = in.expression_size();
  out.operands = in.operand_size();
  out.comments = in.comment_size();
  out.string_references = in.string_reference_size();
  out.data_references = in.data_reference_size();
  out.sections = in.section_size();
  out.libraries = in.library_size();
  std::set<std::string> problems;
  const auto check = [&](bool ok, std::string what) {
    if (!ok) problems.insert(std::move(what));
  };
  // Expressions: a parent before its children; operands: one tree each.
  for (int i = 0; i < in.expression_size(); ++i) {
    const auto& e = in.expression(i);
    check(!e.has_parent_index() || (e.parent_index() >= 0 && e.parent_index() < i), "an expression's parent is not an earlier expression");
  }
  for (const auto& o : in.operand()) {
    int roots = 0;
    for (const int e : o.expression_index()) {
      check(e >= 0 && e < in.expression_size(), "an operand's expression index is out of range");
      if (e >= 0 && e < in.expression_size() && !in.expression(e).has_parent_index()) ++roots;
    }
    check(roots == 1, "an operand's expressions are not one tree");
  }
  // Instructions: their addresses, given or following on, ascending.
  std::vector<std::uint64_t> address(static_cast<std::size_t>(in.instruction_size()));
  std::uint64_t next = 0;
  for (int i = 0; i < in.instruction_size(); ++i) {
    const auto& x = in.instruction(i);
    check(i > 0 || x.has_address(), "the first instruction has no address");
    address[static_cast<std::size_t>(i)] = x.has_address() ? x.address() : next;
    check(i == 0 || address[static_cast<std::size_t>(i)] > address[static_cast<std::size_t>(i - 1)], "instructions are not in address order");
    check(x.mnemonic_index() >= 0 && x.mnemonic_index() < in.mnemonic_size(), "a mnemonic index is out of range");
    for (const int o : x.operand_index()) check(o >= 0 && o < in.operand_size(), "an operand index is out of range");
    for (const int c : x.comment_index()) check(c >= 0 && c < in.comment_size(), "a comment index is out of range");
    check(!x.raw_bytes().empty(), "an instruction has no bytes");
    next = address[static_cast<std::size_t>(i)] + x.raw_bytes().size();
  }
  // In 64 bits: a file's indices may be anything an int holds.
  const auto range_end = [](const auto& r) -> std::int64_t { return r.has_end_index() ? std::int64_t{r.end_index()} : std::int64_t{r.begin_index()} + 1; };
  for (const auto& b : in.basic_block()) {
    for (const auto& r : b.instruction_index()) {
      const std::int64_t end = range_end(r);
      check(r.begin_index() >= 0 && end > r.begin_index() && end <= in.instruction_size(), "a basic block's instruction range is out of range");
    }
  }
  // A block's address: its first instruction's; none where it has no instructions or they're out of
  // range (said above), or it isn't a block.
  const auto block_address = [&](int b) -> std::uint64_t {
    if (b < 0 || b >= in.basic_block_size() || in.basic_block(b).instruction_index_size() == 0) return 0;
    const int at = in.basic_block(b).instruction_index(0).begin_index();
    return at >= 0 && at < in.instruction_size() ? address[static_cast<std::size_t>(at)] : 0;
  };
  std::map<std::uint64_t, std::tuple<int, int, int>> graph_at;  // entry address -> blocks, edges, instructions
  for (const auto& g : in.flow_graph()) {
    bool in_range = true;
    for (const int b : g.basic_block_index()) in_range = in_range && b >= 0 && b < in.basic_block_size() && in.basic_block(b).instruction_index_size() > 0;
    check(in_range, "a flow graph's block index is out of range");
    if (!in_range) continue;
    for (int i = 1; i < g.basic_block_index_size(); ++i) check(block_address(g.basic_block_index(i - 1)) < block_address(g.basic_block_index(i)), "a flow graph's blocks are not in address order");
    check(g.has_entry_basic_block_index() && std::ranges::find(g.basic_block_index(), g.entry_basic_block_index()) != g.basic_block_index().end(),
          "a flow graph's entry is not one of its blocks");
    for (const auto& e : g.edge()) {
      check(std::ranges::find(g.basic_block_index(), e.source_basic_block_index()) != g.basic_block_index().end() &&
                std::ranges::find(g.basic_block_index(), e.target_basic_block_index()) != g.basic_block_index().end(),
            "a flow graph's edge is between blocks it hasn't");
    }
    if (g.has_entry_basic_block_index() && g.entry_basic_block_index() >= 0 && g.entry_basic_block_index() < in.basic_block_size()) {
      // Its blocks' instructions: each range [begin, end), an end not given being begin + 1.
      std::int64_t instructions = 0;
      for (const int b : g.basic_block_index()) {
        for (const auto& r : in.basic_block(b).instruction_index()) instructions += std::clamp<std::int64_t>(range_end(r) - r.begin_index(), 0, in.instruction_size());
      }
      graph_at[block_address(g.entry_basic_block_index())] = {g.basic_block_index_size(), g.edge_size(),
                                                               static_cast<int>(std::min<std::int64_t>(instructions, std::numeric_limits<int>::max()))};
    }
  }
  const auto& cg = in.call_graph();
  for (int i = 0; i < cg.vertex_size(); ++i) {
    const auto& v = cg.vertex(i);
    check(i == 0 || cg.vertex(i - 1).address() < v.address(), "call graph vertices are not sorted by address");
    BinExportFunction f;
    f.address = v.address();
    f.type = vertex_type(v.type());
    f.name = v.mangled_name();
    f.demangled = v.demangled_name();
    if (const auto it = graph_at.find(v.address()); it != graph_at.end()) {
      std::tie(f.blocks, f.edges, f.instructions) = it->second;
    }
    out.functions.push_back(std::move(f));
  }
  for (const auto& e : cg.edge()) {
    check(e.source_vertex_index() >= 0 && e.source_vertex_index() < cg.vertex_size() && e.target_vertex_index() >= 0 && e.target_vertex_index() < cg.vertex_size(),
          "a call graph edge's vertex is out of range");
  }
  for (const auto& r : in.string_reference()) {
    check(r.instruction_index() >= 0 && r.instruction_index() < in.instruction_size() && r.string_table_index() >= 0 && r.string_table_index() < in.string_table_size(),
          "a string reference is out of range");
  }
  for (const auto& c : in.comment()) {
    check(c.instruction_index() >= 0 && c.instruction_index() < in.instruction_size() && c.string_table_index() >= 0 && c.string_table_index() < in.string_table_size(),
          "a comment is out of range");
  }
  for (const auto& d : in.data_reference()) check(d.instruction_index() >= 0 && d.instruction_index() < in.instruction_size(), "a data reference is out of range");
  out.problems.assign(problems.begin(), problems.end());
  return out;
}

Result<BinExportFile> read_binexport_file(const std::filesystem::path& path) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return fail(Errc::NotFound, "can't read " + path.string());
  std::stringstream bytes;
  bytes << f.rdbuf();
  return read_binexport(bytes.str());
}

}  // namespace geryon::bindiff
