#include "geryon/listing/pcode.hh"

#include <algorithm>
#include <cstdio>
#include <map>
#include <optional>

#include "geryon/program/program.hh"

namespace geryon::listing {

namespace {

using lang::PcodeOpData;
using lang::PcodeVarnode;

/// AbstractAppender.stringifyScalarValue: small values in decimal, others in hex (as a
/// Java long, so negatives in two's complement).
std::string scalar(std::uint64_t v) {
  const auto s = static_cast<std::int64_t>(v);
  if (s >= -64 && s <= 64) return std::to_string(s);
  char buf[24];
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
  return buf;
}

std::string hex(std::uint64_t v) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(v));
  return buf;
}

class Line {
 public:
  void add(std::string text, Style style) {
    if (!runs_.empty() && runs_.back().style == style) {
      runs_.back().text += text;
    } else {
      runs_.emplace_back(std::move(text), style);
    }
  }
  void punct(char c) { add(c == '=' ? " = " : std::string(1, c), Style::Separator); }
  [[nodiscard]] Element element() && {
    Element e;
    e.runs = std::move(runs_);
    return e;
  }

 private:
  std::vector<Run> runs_;
};

struct Formatter {
  const program::Program& program;
  const std::vector<std::string>& user_ops;
  bool raw;

  /// formatVarnode for a concrete varnode (a SPACEID template with real offset and size).
  void varnode(Line& out, const PcodeVarnode& v) const {
    const program::AddressSpace* space = program.addresses().find(v.space);
    if (raw) {
      // formatVarnodeRaw.
      const std::uint64_t offset = v.space_ref && space != nullptr ? static_cast<std::uint64_t>(space->space_id()) : v.offset;
      out.add("(" + (v.space_ref ? std::string("const") : v.space) + ", " + hex(offset) + ", " + std::to_string(v.size) + ")",
              Style::Variable);
      return;
    }
    if (v.space == "const" || (space != nullptr && space->type == program::SpaceType::Constant)) {
      out.add(scalar(v.offset), Style::Scalar);
      size(out, v.size);
      return;
    }
    if (space != nullptr && space->type == program::SpaceType::Unique) {
      char buf[24];
      std::snprintf(buf, sizeof buf, "$U%llx", static_cast<unsigned long long>(v.offset));
      out.add(buf, Style::LabelLocal);
      size(out, v.size);
      return;
    }
    // formatAddress: a register by its address and size, else the space and word offset.
    if (space != nullptr) {
      if (const program::Register* reg = program.registers().at(space, v.offset, v.size)) {
        out.add(reg->name, Style::Register);
        if (reg->min_bytes() > v.size) {
          out.punct(':');
          out.add(scalar(static_cast<std::uint64_t>(v.size)), Style::Scalar);
        }
        return;
      }
    }
    const unsigned unit = space != nullptr ? std::max(1u, space->word_size) : 1u;
    out.punct('*');
    out.punct('[');
    out.add(v.space, Style::BlockStart);
    out.punct(']');
    std::string where = hex(v.offset / unit);
    if (v.offset % unit != 0) where += "." + std::to_string(v.offset % unit);
    out.add(where, Style::Address);
    size(out, v.size);
  }

  /// formatSize: ":size", unless 0.
  static void size(Line& out, int n) {
    if (n == 0) return;
    out.punct(':');
    out.add(scalar(static_cast<std::uint64_t>(n)), Style::Scalar);
  }
};

}  // namespace

std::vector<Element> format_pcode(const program::Program& program, std::span<const PcodeOpData> ops,
                                  const std::vector<std::string>& user_ops, bool raw, int max_lines) {
  const Formatter f{program, user_ops, raw};
  // PcodeFormatter.getPcodeOpTemplates: a constant BRANCH/CBRANCH target is relative to the
  // op; each distinct target gets a label index in order of first use, and a label line goes
  // before the op it lands on (none for targets outside the instruction).
  std::map<long long, int> labels;  // target op index -> label index
  for (std::size_t i = 0; i < ops.size(); ++i) {
    const PcodeOpData& op = ops[i];
    if ((op.opcode == "BRANCH" || op.opcode == "CBRANCH") && !op.inputs.empty() && op.inputs[0].space == "const") {
      const long long target = static_cast<long long>(i) + static_cast<std::int64_t>(op.inputs[0].offset);
      labels.try_emplace(target, static_cast<int>(labels.size()));
    }
  }
  std::map<long long, int> placed;  // labels that get a line of their own
  for (const auto& [target, index] : labels) {
    if (target >= 0 && target <= static_cast<long long>(ops.size())) placed.emplace(target, index);
  }
  const bool indent = !placed.empty();
  std::vector<Element> out;
  const auto full = [&] { return max_lines > 0 && static_cast<int>(out.size()) >= max_lines; };
  for (std::size_t i = 0; i <= ops.size(); ++i) {
    if (auto it = placed.find(static_cast<long long>(i)); it != placed.end()) {
      if (full()) return out;
      Line label;
      label.add("<" + std::to_string(it->second) + ">", Style::Label);
      out.push_back(std::move(label).element());
    }
    if (i == ops.size()) break;
    if (full()) return out;
    const PcodeOpData& op = ops[i];
    Line line;
    if (indent) line.add("  ", Style::Separator);
    if (op.output) {
      f.varnode(line, *op.output);
      line.punct('=');
    }
    line.add(std::string(op.opcode), op.opcode == "UNIMPLEMENTED" ? Style::Error : Style::Mnemonic);
    for (std::size_t k = 0; k < op.inputs.size(); ++k) {
      if (k > 0) line.punct(',');
      line.punct(' ');
      const PcodeVarnode& in = op.inputs[k];
      if (k == 0 && !raw) {
        if ((op.opcode == "LOAD" || op.opcode == "STORE") && op.inputs.size() > 1) {
          // formatMemoryInput: "space(offset)".
          line.add(in.space, Style::BlockStart);
          line.punct('(');
          f.varnode(line, op.inputs[1]);
          line.punct(')');
          ++k;
          continue;
        }
        if (op.opcode == "CALLOTHER" && in.space == "const") {
          line.punct('"');
          line.add(in.offset < user_ops.size() ? user_ops[in.offset] : std::string("unknown"), Style::FunctionName);
          line.punct('"');
          continue;
        }
      }
      if (k == 0 && (op.opcode == "BRANCH" || op.opcode == "CBRANCH") && in.space == "const") {
        const long long target = static_cast<long long>(i) + static_cast<std::int64_t>(in.offset);
        line.add("<" + std::to_string(labels.at(target)) + ">", Style::Label);
        continue;
      }
      f.varnode(line, in);
    }
    out.push_back(std::move(line).element());
  }
  return out;
}

}  // namespace geryon::listing
