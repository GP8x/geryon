#include "geryon/decomp/high_text.hh"

#include <algorithm>
#include <cstdio>
#include <sstream>

#include "geryon/lang/sleigh.hh"

namespace geryon::decomp {

namespace {

std::string hex(std::uint64_t value) {
  char out[32];
  std::snprintf(out, sizeof out, "0x%llx", static_cast<unsigned long long>(value));
  return out;
}

std::string json_string(std::string_view text) {
  std::string out = "\"";
  for (const char c : text) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += c;
    } else if (static_cast<unsigned char>(c) < 0x20) {
      char code[8];
      std::snprintf(code, sizeof code, "\\u%04x", static_cast<unsigned>(c));
      out += code;
    } else {
      out += c;
    }
  }
  return out + '"';
}

std::string variable_name(const HighTree& tree, const HighVarnode& v, const HighFormat& format) {
  if (v.high < 0 || static_cast<std::size_t>(v.high) >= tree.variables.size() || !format.symbol_name) return {};
  const std::uint64_t symbol = tree.variables[static_cast<std::size_t>(v.high)].symbol;
  return symbol != 0 ? format.symbol_name(symbol) : std::string();
}

HighRun varnode_run(const HighTree& tree, int varnode, const HighFormat& format) {
  using Kind = HighRun::Kind;
  const HighVarnode& v = tree.varnodes[static_cast<std::size_t>(varnode)];
  Kind kind = Kind::Plain;
  std::string out;
  const std::string name = format.names && !format.raw ? variable_name(tree, v, format) : std::string();
  // No space: a join's pieces, or what the decompiler refers to inside itself (an op, a call).
  const std::string space = v.space != nullptr ? v.space->name : "internal";
  if (format.raw) {
    out = "(" + space + ", " + hex(v.offset) + ", " + std::to_string(v.size) + ")";
  } else if (!name.empty()) {
    kind = Kind::Variable;
    out = name;
  } else if (space == "const") {
    kind = Kind::Number;
    out = hex(v.offset) + ":" + std::to_string(v.size);
  } else if (space == "unique") {
    kind = Kind::Unique;
    out = "u" + hex(v.offset) + ":" + std::to_string(v.size);
  } else if (v.space == nullptr) {
    out = "<internal>";
  } else {
    std::string reg;
    if (v.space != nullptr && v.space->type == program::SpaceType::Register && format.register_name) reg = format.register_name({v.space, v.offset}, v.size);
    kind = !reg.empty() ? Kind::Register : Kind::Address;
    out = !reg.empty() ? reg : space + ":" + hex(v.offset) + ":" + std::to_string(v.size);
  }
  if (format.ids) out += "#" + std::to_string(varnode);
  if (format.flags) {
    std::string flags;
    if (v.input) flags += 'i';
    if (v.persists) flags += 'p';
    if (v.addr_tied) flags += 't';
    if (v.unaffected) flags += 'u';
    if (v.is_volatile) flags += 'v';
    if (!flags.empty()) out += "{" + flags + "}";
  }
  return {kind, std::move(out)};
}

}  // namespace

std::string high_type_name(const HighType& type) {
  switch (type.kind) {
    case HighType::Kind::Void: return "void";
    case HighType::Kind::Pointer: return (type.target ? high_type_name(*type.target) : std::string("void")) + " *";
    case HighType::Kind::Array: return (type.target ? high_type_name(*type.target) : std::string("undefined")) + "[" + std::to_string(type.count) + "]";
    case HighType::Kind::Base: break;
  }
  return type.name.empty() ? "undefined" + std::to_string(type.size) : type.name;
}

std::string high_varnode(const HighTree& tree, int varnode, const HighFormat& format) { return varnode_run(tree, varnode, format).text; }

std::vector<HighRun> high_op_runs(const HighTree& tree, int op, const HighFormat& format) {
  using Kind = HighRun::Kind;
  const HighOp& o = tree.ops[static_cast<std::size_t>(op)];
  std::vector<HighRun> out;
  if (o.output >= 0) {
    out.push_back(varnode_run(tree, o.output, format));
    out.push_back({Kind::Plain, " = "});
  }
  out.push_back({Kind::Operation, std::string(lang::pcode_op_name(o.code))});
  for (std::size_t i = 0; i < o.inputs.size(); ++i) {
    out.push_back({Kind::Plain, i == 0 ? " " : ", "});
    out.push_back(o.inputs[i] >= 0 ? varnode_run(tree, o.inputs[i], format) : HighRun{Kind::Plain, "<none>"});
  }
  return out;
}

std::string high_op(const HighTree& tree, int op, const HighFormat& format) {
  std::string out;
  for (const HighRun& run : high_op_runs(tree, op, format)) out += run.text;
  return out;
}

std::string high_text(const HighTree& tree, const HighFormat& format) {
  std::ostringstream out;
  for (std::size_t b = 0; b < tree.blocks.size(); ++b) {
    const HighBlock& block = tree.blocks[b];
    out << "block " << b;
    if (!block.in.empty()) {
      out << " from";
      for (const int i : block.in) out << ' ' << i;
    }
    if (!block.out.empty()) {
      out << " to";
      for (const int i : block.out) out << ' ' << i;
    }
    out << '\n';
    for (const int op : block.ops) out << "  " << tree.ops[static_cast<std::size_t>(op)].address.str() << "  " << high_op(tree, op, format) << '\n';
  }
  return out.str();
}

std::string high_json(const HighTree& tree, const HighFormat& format) {
  std::ostringstream out;
  const auto varnode = [&](int v) {
    if (v < 0) {
      out << "null";
      return;
    }
    const HighVarnode& n = tree.varnodes[static_cast<std::size_t>(v)];
    out << "{\"id\":" << v << ",\"space\":" << json_string(n.space != nullptr ? n.space->name : "join") << ",\"offset\":" << n.offset << ",\"size\":" << n.size
        << ",\"text\":" << json_string(high_varnode(tree, v, format)) << '}';
  };
  out << "{\"blocks\":[";
  for (std::size_t b = 0; b < tree.blocks.size(); ++b) {
    const HighBlock& block = tree.blocks[b];
    out << (b != 0 ? "," : "") << "{\"index\":" << b << ",\"in\":[";
    for (std::size_t i = 0; i < block.in.size(); ++i) out << (i != 0 ? "," : "") << block.in[i];
    out << "],\"out\":[";
    for (std::size_t i = 0; i < block.out.size(); ++i) out << (i != 0 ? "," : "") << block.out[i];
    out << "],\"ops\":[";
    for (std::size_t i = 0; i < block.ops.size(); ++i) {
      const HighOp& op = tree.ops[static_cast<std::size_t>(block.ops[i])];
      out << (i != 0 ? "," : "") << "{\"address\":" << json_string(op.address.str()) << ",\"seq\":" << op.uniq << ",\"opcode\":" << json_string(lang::pcode_op_name(op.code)) << ",\"output\":";
      varnode(op.output);
      out << ",\"inputs\":[";
      for (std::size_t n = 0; n < op.inputs.size(); ++n) {
        if (n != 0) out << ',';
        varnode(op.inputs[n]);
      }
      out << "]}";
    }
    out << "]}";
  }
  out << "]}";
  return out.str();
}

HighSlice high_slice(const HighTree& tree, int varnode, bool forward) {
  HighSlice out;
  std::vector<int> pending{varnode};
  while (!pending.empty()) {
    const int v = pending.back();
    pending.pop_back();
    if (v < 0 || !out.varnodes.insert(v).second) continue;
    const HighVarnode& n = tree.varnodes[static_cast<std::size_t>(v)];
    if (forward) {
      for (const int read : n.reads) {
        out.ops.insert(read);
        pending.push_back(tree.ops[static_cast<std::size_t>(read)].output);
      }
    } else if (n.def >= 0) {
      out.ops.insert(n.def);
      for (const int input : tree.ops[static_cast<std::size_t>(n.def)].inputs) pending.push_back(input);
    }
  }
  return out;
}

std::vector<DiffLine> diff_lines(const std::vector<std::string>& a, const std::vector<std::string>& b) {
  // Longest common subsequence, past what the two share at either end.
  std::size_t head = 0;
  while (head < a.size() && head < b.size() && a[head] == b[head]) ++head;
  std::size_t tail = 0;
  while (tail < a.size() - head && tail < b.size() - head && a[a.size() - 1 - tail] == b[b.size() - 1 - tail]) ++tail;
  const std::size_t n = a.size() - head - tail, m = b.size() - head - tail;
  std::vector<std::vector<std::uint32_t>> lengths(n + 1, std::vector<std::uint32_t>(m + 1, 0));
  for (std::size_t i = n; i-- > 0;) {
    for (std::size_t j = m; j-- > 0;) {
      lengths[i][j] = a[head + i] == b[head + j] ? lengths[i + 1][j + 1] + 1 : std::max(lengths[i + 1][j], lengths[i][j + 1]);
    }
  }
  std::vector<DiffLine> out;
  for (std::size_t i = 0; i < head; ++i) out.push_back({DiffLine::Kind::Same, a[i]});
  std::size_t i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[head + i] == b[head + j]) {
      out.push_back({DiffLine::Kind::Same, a[head + i]});
      ++i;
      ++j;
    } else if (i < n && (j == m || lengths[i + 1][j] >= lengths[i][j + 1])) {
      out.push_back({DiffLine::Kind::Removed, a[head + i++]});
    } else {
      out.push_back({DiffLine::Kind::Added, b[head + j++]});
    }
  }
  for (std::size_t k = a.size() - tail; k < a.size(); ++k) out.push_back({DiffLine::Kind::Same, a[k]});
  return out;
}

}  // namespace geryon::decomp
