#include "geryon/lang/sleigh.hh"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>

#include "globalcontext.hh"
#include "libsla_init.hh"
#include "loadimage.hh"
#include "pcodeparse.hh"
#include "slaformat.hh"
#include "sleigh.hh"
#include "xml.hh"

namespace geryon::lang {

namespace fs = std::filesystem;

namespace detail {

namespace {

std::mutex& xml_parser() {
  static std::mutex parser;
  return parser;
}

}  // namespace

ghidra::Document* parse_document(ghidra::DocumentStorage& store, std::istream& in) {
  const std::lock_guard<std::mutex> lock(xml_parser());
  return store.parseDocument(in);
}

ghidra::Document* open_document(ghidra::DocumentStorage& store, const std::string& file) {
  const std::lock_guard<std::mutex> lock(xml_parser());
  return store.openDocument(file);
}

void ensure_libsla_initialized() {
  static std::once_flag once;
  std::call_once(once, [] {
    ghidra::AttributeId::initialize();
    ghidra::ElementId::initialize();
  });
}

}  // namespace detail

namespace {

/// Serves bytes from a caller-provided window; bytes outside it read as zero. Sleigh always
/// pre-loads a fixed-size buffer at the instruction address, so reads past the window are
/// normal. A truncated instruction shows up as a decoded length that overruns the window.
class WindowLoadImage final : public ghidra::LoadImage {
 public:
  WindowLoadImage() : ghidra::LoadImage("geryon-window") {}

  void set_window(std::span<const std::byte> bytes, std::uint64_t base) {
    bytes_ = bytes;
    base_ = base;
  }

  void loadFill(ghidra::uint1* ptr, ghidra::int4 size, const ghidra::Address& addr) override {
    const std::uint64_t start = addr.getOffset();
    for (ghidra::int4 i = 0; i < size; ++i) {
      const std::uint64_t off = start + static_cast<std::uint64_t>(i);
      if (off < base_ || off - base_ >= bytes_.size()) {
        ptr[i] = 0;
      } else {
        ptr[i] = static_cast<ghidra::uint1>(bytes_[off - base_]);
      }
    }
  }
  std::string getArchType() const override { return "geryon"; }
  void adjustVma(long) override {}

 private:
  std::span<const std::byte> bytes_;
  std::uint64_t base_ = 0;
};

class CaptureEmit final : public ghidra::AssemblyEmit {
 public:
  void dump(const ghidra::Address&, const std::string& mnem, const std::string& operands) override {
    mnemonic = mnem;
    body = operands;
  }
  std::string mnemonic;
  std::string body;
};

std::string attr(const ghidra::Element& el, std::string_view name) {
  for (int i = 0; i < el.getNumAttributes(); ++i) {
    if (el.getAttributeName(i) == name) return el.getAttributeValue(i);
  }
  return {};
}

std::optional<std::string> opt_attr(const ghidra::Element& el, std::string_view name) {
  for (int i = 0; i < el.getNumAttributes(); ++i) {
    if (el.getAttributeName(i) == name) return el.getAttributeValue(i);
  }
  return std::nullopt;
}

XmlNode xml_node(const ghidra::Element& el) {
  XmlNode n;
  n.name = el.getName();
  for (int i = 0; i < el.getNumAttributes(); ++i) n.attributes.emplace_back(el.getAttributeName(i), el.getAttributeValue(i));
  for (const ghidra::Element* c : el.getChildren()) n.children.push_back(xml_node(*c));
  n.text = el.getContent();
  return n;
}

/// <context_data>: <context_set>/<tracked_set space= first= last=> groups of <set/>.
void read_context_data(const ghidra::Element& section, std::vector<ContextSetting>& out) {
  for (const ghidra::Element* group : section.getChildren()) {
    const bool context = group->getName() == "context_set";
    if (!context && group->getName() != "tracked_set") continue;
    ContextSetting range;
    range.context = context;
    range.space = attr(*group, "space");
    if (auto f = opt_attr(*group, "first")) range.first = std::strtoull(f->c_str(), nullptr, 0);
    if (auto l = opt_attr(*group, "last")) range.last = std::strtoull(l->c_str(), nullptr, 0);
    for (const ghidra::Element* set : group->getChildren()) {
      if (set->getName() != "set") continue;
      ContextSetting s = range;
      s.name = attr(*set, "name");
      s.value = attr(*set, "val");
      out.push_back(std::move(s));
    }
  }
}

/// <context_data><context_set><set name= val=/> defaults from a .pspec.
Result<ContextOverrides> read_pspec_context_defaults(const fs::path& pspec) {
  ContextOverrides values;
  if (pspec.empty()) return values;
  try {
    ghidra::DocumentStorage store;
    const ghidra::Element* root = detail::open_document(store, pspec.string())->getRoot();
    for (const ghidra::Element* section : root->getChildren()) {
      if (section->getName() != "context_data") continue;
      for (const ghidra::Element* set_group : section->getChildren()) {
        if (set_group->getName() != "context_set") continue;
        for (const ghidra::Element* set : set_group->getChildren()) {
          if (set->getName() != "set") continue;
          const std::string name = attr(*set, "name");
          const std::string val = attr(*set, "val");
          if (name.empty() || val.empty()) continue;
          values[name] = static_cast<std::uint32_t>(std::strtoul(val.c_str(), nullptr, 0));
        }
      }
    }
  } catch (const ghidra::DecoderError& e) {
    return fail(Errc::Parse, pspec.string() + ": " + e.explain);
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Parse, pspec.string() + ": " + e.explain);
  }
  return values;
}

}  // namespace

std::string Instruction::text() const { return body.empty() ? mnemonic : mnemonic + " " + body; }

namespace {

/// The context database, with one fixed set of context words served at every address
/// (libsla's ContextCache keeps a pointer to them, so they are updated in place).
class FixedContext final : public ghidra::ContextInternal {
 public:
  const ghidra::uintm* getContext(const ghidra::Address&) const override { return words.data(); }
  const ghidra::uintm* getContext(const ghidra::Address&, ghidra::uintb& first, ghidra::uintb& last) const override {
    first = 0;
    last = ~ghidra::uintb{0};
    return words.data();
  }
  /// Back to the defaults (the registered variables' default values; no regions are set).
  void use_defaults(const ghidra::Address& at) {
    words.assign(static_cast<std::size_t>(std::max(getContextSize(), 1)), 0);
    const ghidra::uintm* d = ContextInternal::getContext(at);
    for (int i = 0; i < getContextSize(); ++i) words[static_cast<std::size_t>(i)] = d[i];
  }
  std::vector<ghidra::uintm> words = std::vector<ghidra::uintm>(16, 0);
};

SleighHandle to_handle(const ghidra::FixedHandle& h) {
  SleighHandle out;
  if (h.space == nullptr) return out;
  out.space = h.space->getName();
  out.offset = h.offset_offset;
  out.size = static_cast<int>(h.size);
  if (h.offset_space != nullptr) out.offset_space = h.offset_space->getName();
  out.offset_size = static_cast<int>(h.offset_size);
  return out;
}

/// Java Sleigh's printList for operands and constructors: characters, and the handles of
/// the symbols that stand for varnodes.
class OperandPrinter {
 public:
  explicit OperandPrinter(ghidra::ParserWalkerChange& walker) : walker_(walker) {}

  void operand(const ghidra::OperandSymbol& sym, std::vector<OperandElement>& list) {
    walker_.pushOperand(sym.getIndex());
    const ghidra::TripleSymbol* triple = sym.getDefiningSymbol();
    if (triple != nullptr) {
      if (triple->getType() == ghidra::SleighSymbol::subtable_symbol) {
        constructor(*walker_.getConstructor(), list);
      } else if (triple->getType() == ghidra::SleighSymbol::name_symbol) {
        std::ostringstream text;
        triple->print(text, walker_);
        for (char c : text.str()) list.push_back({.is_handle = false, .ch = c, .handle = {}, .fixable = true});
      } else {
        list.push_back({.is_handle = true, .ch = 0, .handle = to_handle(walker_.getParentHandle()), .fixable = true});
      }
    } else {
      // An expression: a constant as wide as the operand's bytes when it has no size.
      OperandElement e{.is_handle = true, .ch = 0, .handle = to_handle(walker_.getParentHandle()), .fixable = true};
      if (e.handle.offset_size == 0) e.handle.offset_size = walker_.getPoint()->length;
      list.push_back(std::move(e));
    }
    walker_.popOperand();
  }

  void constructor(const ghidra::Constructor& ct, std::vector<OperandElement>& list) {
    int printed = 0;
    std::optional<std::size_t> last;  // the one handle the first printed operand gave
    int last_index = -1;
    for (const std::string& piece : ct.getPrintPieces()) {
      const std::size_t before = list.size();
      if (piece.empty()) continue;
      if (piece[0] == '\n') {
        const int index = piece[1] - 'A';
        operand(*ct.getOperand(index), list);
        if (before != list.size() && ++printed == 1) {
          for (std::size_t n = before; n < list.size(); ++n) {
            if (!list[n].is_handle) continue;
            if (last) {
              last.reset();
              break;
            }
            last = n;
            last_index = index;
          }
        }
      } else {
        for (char c : piece) list.push_back({.is_handle = false, .ch = c, .handle = {}, .fixable = true});
      }
    }
    // HandleTpl.fixPrintPiece: a constant passed up as a pointer is shown as the address
    // the constructor exports.
    // Once refused, a handle stays as it is (FixedHandle.fixable), so an enclosing
    // constructor can't fix it either.
    const ghidra::ConstructTpl* templ = ct.getTempl();
    if (printed != 1 || !last || !list[*last].fixable || templ == nullptr || templ->getResult() == nullptr) return;
    const ghidra::HandleTpl& res = *templ->getResult();
    OperandElement& e = list[*last];
    SleighHandle& h = e.handle;
    if (h.space.empty() || h.space != walker_.getConstSpace()->getName() ||
        (res.getSpace().getType() == ghidra::ConstTpl::spaceid && res.getSpace().isUniqueSpace()) ||
        res.getPtrOffset().getType() != ghidra::ConstTpl::handle || res.getPtrOffset().getHandleIndex() != last_index) {
      e.fixable = false;
      return;
    }
    const ghidra::AddrSpace* space = res.getSpace().fixSpace(walker_);
    h.space = space->getName();
    h.offset = space->getWordSize() * h.offset;
    h.size = static_cast<int>(res.getSize().fix(walker_));
  }

 private:
  ghidra::ParserWalkerChange& walker_;
};

/// Collects the inputs of INT_ADD ops.
class AddCollector final : public ghidra::PcodeEmit {
 public:
  void dump(const ghidra::Address&, ghidra::OpCode opc, ghidra::VarnodeData* output, ghidra::VarnodeData* vars, ghidra::int4 isize) override {
    if (output != nullptr && output->space != nullptr && output->space->getType() == ghidra::IPTR_INTERNAL) outputs.emplace_back(output->offset, static_cast<int>(output->size));
    if ((opc != ghidra::CPUI_INT_ADD && opc != ghidra::CPUI_INT_SUB) || isize != 2) return;
    const auto h = [](const ghidra::VarnodeData& v) {
      SleighHandle out;
      if (v.space != nullptr) out.space = v.space->getName();
      out.offset = v.offset;
      out.size = static_cast<int>(v.size);
      return out;
    };
    if (opc == ghidra::CPUI_INT_ADD) adds.emplace_back(h(vars[0]), h(vars[1]));
    if (output != nullptr) sums.push_back({opc == ghidra::CPUI_INT_SUB, {h(vars[0]), h(vars[1])}, h(*output)});
  }
  std::vector<std::pair<SleighHandle, SleighHandle>> adds;
  std::vector<DecodedInstruction::OperandSum> sums;
  std::vector<std::pair<std::uint64_t, int>> outputs;  ///< unique varnodes it writes
};

/// Collects an instruction's p-code ops.
class OpCollector final : public ghidra::PcodeEmit {
 public:
  void dump(const ghidra::Address&, ghidra::OpCode opc, ghidra::VarnodeData* outvar, ghidra::VarnodeData* vars,
            ghidra::int4 isize) override {
    const auto vn = [](const ghidra::VarnodeData& v) {
      PcodeVarnode out;
      if (v.space != nullptr) out.space = v.space->getName();
      out.offset = v.offset;
      out.size = static_cast<int>(v.size);
      return out;
    };
    PcodeOpData op;
    op.opcode = pcode_op_name(static_cast<int>(opc));
    op.code = static_cast<int>(opc);
    if (outvar != nullptr) op.output = vn(*outvar);
    for (ghidra::int4 i = 0; i < isize; ++i) {
      if (i == 0 && (opc == ghidra::CPUI_LOAD || opc == ghidra::CPUI_STORE)) {
        // The space operand is a constant holding the space itself.
        const ghidra::AddrSpace* spc = vars[0].getSpaceFromConst();
        op.inputs.push_back({spc != nullptr ? spc->getName() : std::string("?"), 0, 0, true});
      } else {
        op.inputs.push_back(vn(vars[i]));
      }
    }
    ops.push_back(std::move(op));
  }
  std::vector<PcodeOpData> ops;
};

/// Constructor.printSeparator: the text between the mnemonic constructor's operands.
std::optional<std::string> separator(const ghidra::Constructor& ct, int index) {
  const auto& pieces = ct.getPrintPieces();
  std::size_t cur = 0;
  while (cur < pieces.size() && (pieces[cur].empty() || pieces[cur][0] != ' ')) ++cur;
  ++cur;
  int op = 0;
  std::string buf;
  for (std::size_t i = cur; i < pieces.size() && op <= index; ++i) {
    if (pieces[i].empty()) continue;
    if (pieces[i][0] == '\n') {
      if (op == index) break;
      ++op;
    } else if (op == index) {
      buf += pieces[i];
    }
  }
  // replaceAll(",\\s+", ",")
  std::string out;
  for (std::size_t i = 0; i < buf.size(); ++i) {
    out += buf[i];
    if (buf[i] == ',') {
      std::size_t j = i + 1;
      while (j < buf.size() && std::isspace(static_cast<unsigned char>(buf[j])) != 0) ++j;
      i = j - 1;
    }
  }
  if (out.empty()) return std::nullopt;
  return out;
}

}  // namespace

/// Sleigh with its count of named p-code sections (SleighBase keeps it protected).
class SectionedSleigh : public ghidra::Sleigh {
 public:
  using ghidra::Sleigh::Sleigh;
  [[nodiscard]] ghidra::uint4 sections() const { return numSections; }
  [[nodiscard]] const ghidra::SubtableSymbol& root_table() const { return *root; }
  [[nodiscard]] std::uint64_t first_unique() const { return getUniqueBase(); }
  [[nodiscard]] ghidra::SymbolScope* global_scope() { return symtab.getGlobalScope(); }
  /// The source file a constructor's index names, as the .sla recorded it.
  [[nodiscard]] std::string source_file(int index) {
    try {
      return indexer.getFilename(index);
    } catch (...) {
      return {};
    }
  }
};

struct SleighDisassembler::Impl {
  WindowLoadImage image;
  FixedContext context;
  SectionedSleigh sleigh{&image, &context};
  std::vector<std::unique_ptr<ghidra::ConstructTpl>> snippets;
};


SleighDisassembler::SleighDisassembler(LanguageDescription language, std::unique_ptr<Impl> impl)
    : language_(std::move(language)), impl_(std::move(impl)) {
  static std::atomic<std::uint64_t> made{0};
  id_ = ++made;
}

SleighDisassembler::~SleighDisassembler() = default;

int SleighDisassembler::instruction_alignment() const { return impl_->sleigh.getAlignment(); }

const ghidra::SleighBase& SleighDisassembler::sleigh_base() const { return impl_->sleigh; }

namespace {

/// A snippet compiled as Java's PcodeParser compiles a payload (PcodeInjectLibrary.parseInject):
/// a temporary every SleighBase.MAX_UNIQUE_SIZE bytes (PcodeParser.allocateTemp), where libsla's
/// PcodeSnippet goes 16 at a time. The decompiler's temporaries in an injection are then where
/// Ghidra's are.
class JavaSnippet final : public ghidra::PcodeSnippet {
 public:
  JavaSnippet(const ghidra::SleighBase* language, ghidra::uint4 base) : PcodeSnippet(language), next_(base) {}
  [[nodiscard]] ghidra::uint4 next() const { return next_; }

 private:
  ghidra::uint4 allocateTemp() override {
    const ghidra::uint4 at = next_;
    next_ += ghidra::SleighBase::MAX_UNIQUE_SIZE;
    return at;
  }
  ghidra::uint4 next_;
};

}  // namespace

Result<int> SleighDisassembler::compile_snippet(const std::string& body, std::span<const std::string> operands, std::uint64_t& unique) const {
  static std::mutex parser;  // the generated parser keeps its state in globals
  const std::lock_guard<std::mutex> lock(parser);
  try {
    JavaSnippet compiler(&impl_->sleigh, static_cast<ghidra::uint4>(unique));
    for (std::size_t i = 0; i < operands.size(); ++i) compiler.addOperand(operands[i], static_cast<ghidra::int4>(i));
    std::istringstream text(body);
    if (!compiler.parseStream(text)) return fail(Errc::Parse, "a p-code snippet: " + compiler.getErrorMessage());
    unique = compiler.next();
    impl_->snippets.emplace_back(compiler.releaseResult());
    return static_cast<int>(impl_->snippets.size()) - 1;
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Parse, "a p-code snippet: " + e.explain);
  }
}

std::vector<std::string> SleighDisassembler::context_fields() const {
  std::vector<std::string> out;
  std::vector<ghidra::SleighSymbol*> symbols;
  ghidra::SymbolScope* scope = impl_->sleigh.global_scope();
  for (auto it = scope->begin(); it != scope->end(); ++it) symbols.push_back(*it);
  std::ranges::sort(symbols, {}, [](const ghidra::SleighSymbol* s) { return s->getId(); });
  for (const ghidra::SleighSymbol* s : symbols) {
    if (s->getType() == ghidra::SleighSymbol::context_symbol) out.push_back(s->getName());
  }
  return out;
}

bool SleighDisassembler::snippet_falls_through(int snippet) const {
  const auto& ops = impl_->snippets.at(static_cast<std::size_t>(snippet))->getOpvec();
  if (ops.empty()) return true;
  const ghidra::OpCode last = ops.back()->getOpcode();
  return last != ghidra::CPUI_BRANCH && last != ghidra::CPUI_BRANCHIND && last != ghidra::CPUI_RETURN;
}

Result<std::vector<PcodeOpData>> SleighDisassembler::snippet_pcode(int snippet, const SnippetSite& site) const {
  try {
    SectionedSleigh& sleigh = impl_->sleigh;
    ghidra::AddrSpace* space = sleigh.getSpaceByName(site.space);
    if (space == nullptr) return fail(Errc::Parse, "a p-code snippet at an unknown space, " + site.space);
    ghidra::ParserContext pos(nullptr, nullptr);
    pos.initialize(sleigh.getConstantSpace());
    const ghidra::Address base(space, site.base);
    pos.setAddr(base);
    pos.setNaddr(ghidra::Address(space, site.next));
    pos.setCalladdr(ghidra::Address(space, site.call));
    ghidra::ParserWalkerChange walker(&pos);
    pos.deallocateState(walker);
    // setupParameters: an operand is what the varnode at the site is.
    ghidra::int4 index = 0;
    const auto operand = [&](const PcodeVarnode& v) {
      pos.allocateOperand(index++, walker);
      ghidra::FixedHandle& hand = walker.getParentHandle();
      hand.space = sleigh.getSpaceByName(v.space);
      hand.offset_offset = v.offset;
      hand.size = static_cast<ghidra::uint4>(v.size);
      hand.offset_space = nullptr;
      walker.popOperand();
    };
    for (const PcodeVarnode& v : site.inputs) operand(v);
    for (const PcodeVarnode& v : site.outputs) operand(v);
    ghidra::PcodeCacher cacher;
    ghidra::SleighBuilder builder(&walker, nullptr, &cacher, sleigh.getConstantSpace(), sleigh.getUniqueSpace(), 0);
    builder.build(impl_->snippets.at(static_cast<std::size_t>(snippet)).get(), -1);
    cacher.resolveRelatives();
    OpCollector ops;
    cacher.emit(base, &ops);
    return std::move(ops.ops);
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Parse, "a p-code snippet: " + e.explain);
  }
}

Result<std::unique_ptr<SleighDisassembler>> SleighDisassembler::open(
    const LanguageDescription& language, const ContextOverrides& overrides) {
  detail::ensure_libsla_initialized();
  std::error_code ec;
  if (language.sla_file.empty() || !fs::is_regular_file(language.sla_file, ec)) {
    return fail(Errc::NotFound,
                "compiled Sleigh spec " + language.sla_file.string() + " not found for " + language.id);
  }

  auto defaults = read_pspec_context_defaults(language.processor_spec);
  if (!defaults) return std::unexpected(defaults.error());
  for (const auto& [name, value] : overrides) (*defaults)[name] = value;

  auto impl = std::make_unique<Impl>();
  try {
    // libsla reads the .sla through a <sleigh>path</sleigh> tag (see sleighexample.cc).
    ghidra::DocumentStorage store;
    std::ostringstream tag;
    tag << "<sleigh>" << language.sla_file.string() << "</sleigh>";
    std::istringstream in(tag.str());
    store.registerTag(detail::parse_document(store, in)->getRoot());
    impl->sleigh.initialize(store);
    // SleighArchitecture.modifySpaces: the .ldefs' <truncate_space> shrinks a space's
    // addresses (a 32-bit variant of a 64-bit spec), as Java's SleighLanguage does.
    for (const auto& [space, size] : language.truncated_spaces) {
      std::ostringstream xml;
      xml << "<truncate_space space=\"" << space << "\" size=\"" << size << "\"/>";
      std::istringstream xin(xml.str());
      ghidra::DocumentStorage doc;
      ghidra::XmlDecode decoder(&impl->sleigh, detail::parse_document(doc, xin)->getRoot());
      ghidra::TruncationTag truncation;
      truncation.decode(decoder);
      impl->sleigh.truncateSpace(truncation);
    }
    for (const auto& [name, value] : *defaults) {
      impl->context.setVariableDefault(name, value);
    }
  } catch (const ghidra::DecoderError& e) {
    return fail(Errc::Parse, language.sla_file.string() + ": " + e.explain);
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Parse, language.sla_file.string() + ": " + e.explain);
  }
  return std::unique_ptr<SleighDisassembler>(new SleighDisassembler(language, std::move(impl)));
}

int SleighDisassembler::context_words() const { return impl_->context.getContextSize(); }

namespace {

// SleighInstructionPrototype's flow flags.
constexpr int kFlowReturn = 0x01, kFlowCallIndirect = 0x02, kFlowBranchIndirect = 0x04, kFlowCall = 0x08,
              kFlowJumpOut = 0x10, kFlowNoFallthru = 0x20, kFlowBranchToEnd = 0x40, kFlowLabel = 0x100;

using FlowRecord = DecodedInstruction::FlowRecord;

/// walkTemplates: the flows of the constructors' templates of a section (-1: the main one),
/// in order, following the build directives into sub-constructors. A named section a
/// constructor doesn't define builds every operand (OpTplWalker).
/// ConstructState.hashCode: the constructors of an instruction, all the way down.
void hash_constructors(ghidra::ParserWalker& walker, std::uint64_t& hash, int depth) {
  const ghidra::Constructor* ct = walker.getConstructor();
  if (ct == nullptr || depth > 64) return;
  hash = (hash ^ static_cast<std::uint64_t>(ct->getId())) * 0x100000001b3ULL;
  for (int i = 0; i < ct->getNumOperands(); ++i) {
    walker.pushOperand(i);
    if (walker.isState()) hash_constructors(walker, hash, depth + 1);
    walker.popOperand();
  }
}

void walk_flows(ghidra::ParserWalker& walker, int section, std::vector<FlowRecord>& flows, int& delay, bool& cross, int depth) {
  const ghidra::Constructor* ct = walker.getConstructor();
  if (ct == nullptr || depth > 64) return;
  const ghidra::ConstructTpl* tpl = section < 0 ? ct->getTempl() : ct->getNamedTempl(section);
  if (tpl == nullptr) {
    if (section < 0) return;
    for (int i = 0; i < ct->getNumOperands(); ++i) {
      walker.pushOperand(i);
      if (walker.isState()) walk_flows(walker, section, flows, delay, cross, depth + 1);
      walker.popOperand();
    }
    return;
  }
  using ghidra::ConstTpl;
  const auto add = [&](int flags) { flows.push_back({flags, 0, -1, std::nullopt}); };
  // addExplicitFlow and gatherFlows: an operand that's a code address, or the next instruction.
  const auto add_target = [&](const ghidra::OpTpl* op) {
    if (op->numInput() == 0 || (flows.back().flags & (kFlowJumpOut | kFlowCall)) == 0) return;
    const ghidra::ConstTpl& offset = op->getIn(0)->getOffset();
    if (offset.getType() == ConstTpl::handle) {
      const int operand = offset.getHandleIndex();
      if (operand >= ct->getNumOperands() || !ct->getOperand(operand)->isCodeAddress()) return;
      const ghidra::FixedHandle& hand = walker.getFixedHandle(operand);
      // getHandleAddr: none for a unique varnode or a dynamic one, else in the handle's own space.
      if (hand.space != nullptr && hand.offset_space == nullptr && hand.space->getType() != ghidra::IPTR_INTERNAL) {
        flows.back().target = hand.offset_offset;
        flows.back().target_space = hand.space->getName();
      }
    } else if (offset.getType() == ConstTpl::j_next2) {
      flows.back().target = walker.getN2addr().getOffset();
    }
  };
  for (const ghidra::OpTpl* op : tpl->getOpvec()) {
    const auto dest_type = [&] { return op->numInput() > 0 ? op->getIn(0)->getOffset().getType() : ConstTpl::real; };
    switch (op->getOpcode()) {
      case ghidra::CPUI_MULTIEQUAL: {  // build directive
        const int index = static_cast<int>(op->getIn(0)->getOffset().getReal());
        if (index < 0 || index >= ct->getNumOperands()) break;
        walker.pushOperand(index);
        if (walker.isState()) walk_flows(walker, section, flows, delay, cross, depth + 1);
        walker.popOperand();
        break;
      }
      case ghidra::CPUI_PTRSUB: {  // crossbuild directive: the instruction it builds, and its section
        cross = true;
        FlowRecord r{kFlowCrossBuild, 0, -1, std::nullopt};
        try {
          const ghidra::VarnodeTpl* vn = op->getIn(0);
          ghidra::AddrSpace* space = vn->getSpace().fixSpace(walker);
          r.cross_address = space->wrapOffset(vn->getOffset().fix(walker));
          r.cross_section = op->numInput() > 1 ? static_cast<int>(op->getIn(1)->getOffset().getReal()) : -1;
        } catch (const ghidra::LowlevelError&) {
          r.cross_section = -2;  // its address can't be worked out
        }
        flows.push_back(r);
        break;
      }
      case ghidra::CPUI_BRANCHIND: add(kFlowBranchIndirect | kFlowNoFallthru); break;
      case ghidra::CPUI_BRANCH: {
        const auto t = dest_type();
        add(t == ConstTpl::j_next                                   ? kFlowBranchToEnd
            : t == ConstTpl::j_start || t == ConstTpl::j_relative ? kFlowNoFallthru
                                                                    : kFlowJumpOut | kFlowNoFallthru);
        add_target(op);
        break;
      }
      case ghidra::CPUI_CBRANCH: {
        const auto t = dest_type();
        add(t == ConstTpl::j_next ? kFlowBranchToEnd
            : t == ConstTpl::j_next2 ? kFlowJumpOut
            : (t != ConstTpl::j_start && t != ConstTpl::j_relative) ? kFlowJumpOut
                                                                    : 0);
        add_target(op);
        break;
      }
      case ghidra::CPUI_CALL:
        add(kFlowCall);
        add_target(op);
        break;
      case ghidra::CPUI_CALLIND: add(kFlowCallIndirect); break;
      case ghidra::CPUI_RETURN: add(kFlowReturn | kFlowNoFallthru); break;
      case ghidra::CPUI_PTRADD: add(kFlowLabel); break;  // label directive
      case ghidra::CPUI_INDIRECT:                                   // delay slot directive
        delay = std::max(delay, static_cast<int>(op->getIn(0)->getOffset().getReal()));
        break;
      default: break;
    }
  }
}

}  // namespace

std::string flow_type_name(int f) {
  if ((f & kFlowLabel) != 0) f |= kFlowBranchToEnd;
  f &= ~(kFlowCrossBuild | kFlowLabel);
  constexpr int R = kFlowReturn, CI = kFlowCallIndirect, BI = kFlowBranchIndirect, C = kFlowCall, J = kFlowJumpOut,
                N = kFlowNoFallthru, E = kFlowBranchToEnd;
  switch (f) {
    case 0:
    case E: return "FALL_THROUGH";
    case C: return "UNCONDITIONAL_CALL";
    case C | N | R: return "CALL_TERMINATOR";
    case CI | N | R: return "COMPUTED_CALL_TERMINATOR";
    case C | E: return "CONDITIONAL_CALL";
    case C | N | J: return "COMPUTED_JUMP";
    case C | N | E | R: return "UNCONDITIONAL_CALL";
    case CI: return "COMPUTED_CALL";
    case BI | N: return "COMPUTED_JUMP";
    case BI | E:
    case BI | N | E:
    case BI | J | N | E: return "CONDITIONAL_COMPUTED_JUMP";
    case CI | E:
    case CI | N | E: return "CONDITIONAL_COMPUTED_CALL";
    case R | N: return "TERMINATOR";
    case R | E:
    case R | N | E: return "CONDITIONAL_TERMINATOR";
    case J: return "CONDITIONAL_JUMP";
    case J | N: return "UNCONDITIONAL_JUMP";
    case J | N | E: return "CONDITIONAL_JUMP";
    case J | N | R: return "JUMP_TERMINATOR";
    case J | N | BI: return "COMPUTED_JUMP";
    case BI | N | R: return "JUMP_TERMINATOR";
    case N: return "TERMINATOR";
    case E | J: return "CONDITIONAL_JUMP";
    case N | E: return "FALL_THROUGH";
    default: return "INVALID";
  }
}

namespace {

/// flowListToFlowType.
std::string flows_type_name(const std::vector<FlowRecord>& flows) {
  if (flows.empty()) return "FALL_THROUGH";
  int f = 0;
  for (const FlowRecord& r : flows) {
    f &= ~(kFlowNoFallthru | kFlowCrossBuild | kFlowLabel);
    f |= r.flags;
  }
  return flow_type_name(f);
}

}  // namespace

namespace {

/// SleighDebugLogger's masks of a parsed instruction. Java traces the parse; here the parse is
/// done, so it's replayed: each table's decision tree is walked again down to its constructor,
/// whose context changes then apply for those after it, as Sleigh::resolve does.
class MaskTracer {
 public:
  using Mask = std::vector<std::uint8_t>;

  MaskTracer(std::size_t length, bool big_endian) : length_(length), big_endian_(big_endian), pattern_(length, 0) {}

  /// The bits a table's choice of the walker's constructor rests on, then its subtables'.
  Mask table(ghidra::ParserWalkerChange& w, const ghidra::SubtableSymbol& symbol, bool main_group) {
    Mask mask(length_, 0);
    trace(*symbol.getDecisionNode(), w, mask);
    const ghidra::Constructor* ct = w.getConstructor();
    ct->applyContext(w);
    for (int i = 0; i < ct->getNumOperands(); ++i) {
      const ghidra::OperandSymbol* sym = ct->getOperand(i);
      const auto* sub = dynamic_cast<const ghidra::SubtableSymbol*>(sym->getDefiningSymbol());
      if (sub == nullptr) continue;
      w.pushOperand(i);
      const Mask part = table(w, *sub, false);
      w.popOperand();
      if (main_group) groups_[sym->getName()] = part;  // what buildOperandMask falls back on
      merge(mask, part);
    }
    return mask;
  }

  /// The bits the chosen constructors' own patterns fix, each where it is.
  [[nodiscard]] const Mask& pattern() const { return pattern_; }

  /// buildOperandMask, with the walker at the mnemonic constructor.
  Mask operand(ghidra::ParserWalker& w, const ghidra::OperandSymbol& sym) {
    Mask mask(length_, 0);
    combine_operand(w, sym, mask);
    if (std::ranges::all_of(mask, [](std::uint8_t b) { return b == 0; })) {
      if (auto it = groups_.find(sym.getName()); it != groups_.end()) return it->second;
    }
    return mask;
  }

 private:
  static void merge(Mask& into, const Mask& from) {
    for (std::size_t i = 0; i < into.size(); ++i) into[i] |= from[i];
  }

  void set(Mask& mask, std::size_t index, std::uint8_t bits) const {
    if (index < length_) mask[index] |= bits;
  }

  /// DecisionNode.resolve, gathering the bits it looks at.
  void trace(const ghidra::DecisionNode& node, ghidra::ParserWalker& w, Mask& mask) const {
    const std::size_t base = w.getOffset(-1);
    const ghidra::DecisionNode* at = &node;
    while (at->getBitSize() != 0) {
      const int size = at->getBitSize(), start = at->getStartBit();
      if (at->isContextDecision()) {
        at = at->getChild(static_cast<int>(w.getContextBits(start, size)));
        continue;
      }
      // As Java's, to show what Ghidra shows: the bits as a word at the constructor's offset, the
      // shift taken modulo 32. PatternBlock normalizes that word past its leading zero bytes, and
      // the logger then writes it at the constructor's offset all the same, so these bits land
      // earlier than they are. The patterns' own bits, below, are where they belong.
      std::uint32_t word = (0xffffffffU << ((32 - size) & 31)) >> (start & 31);
      while (word != 0 && (word & 0xff000000U) == 0) word <<= 8;
      for (int i = 0; i < 4; ++i) set(mask, base + static_cast<std::size_t>(i), static_cast<std::uint8_t>(word >> (24 - i * 8)));
      at = at->getChild(static_cast<int>(w.getInstructionBits(start, size)));
    }
    for (const auto& [pattern, constructor] : at->getPatterns()) {
      if (!pattern->isMatch(w)) continue;
      const int bytes = pattern->getLength(false);
      for (int i = 0; i < bytes; ++i) {
        const auto bits = static_cast<std::uint8_t>(pattern->getMask(i * 8, 8, false));
        set(mask, base + static_cast<std::size_t>(i), bits);
        set(pattern_, base + static_cast<std::size_t>(i), bits);
      }
      return;
    }
  }

  void combine_operand(ghidra::ParserWalker& w, const ghidra::OperandSymbol& sym, Mask& mask) {
    const ghidra::PatternExpression* expression = nullptr;
    const int hand = sym.getIndex();
    if (const ghidra::TripleSymbol* triple = sym.getDefiningSymbol()) {
      if (triple->getType() == ghidra::SleighSymbol::subtable_symbol) {
        w.pushOperand(hand);
        combine_symbol(w, mask);
        w.popOperand();
      } else {
        try {
          expression = triple->getPatternExpression();
        } catch (const ghidra::LowlevelError&) {  // some symbols have none
        }
      }
    } else {
      expression = sym.getDefiningExpression();
    }
    if (sym.getOffsetBase() < 0) {
      combine_pattern(w, expression, w.getOffset(-1) + sym.getRelativeOffset(), mask);
    } else {
      w.pushOperand(hand);
      combine_pattern(w, expression, w.getOffset(-1), mask);
      w.popOperand();
    }
  }

  void combine_pattern(ghidra::ParserWalker& w, const ghidra::PatternExpression* expression, std::size_t offset, Mask& mask) {
    if (const auto* unary = dynamic_cast<const ghidra::UnaryExpression*>(expression)) {
      combine_pattern(w, unary->getUnary(), offset, mask);
    } else if (const auto* binary = dynamic_cast<const ghidra::BinaryExpression*>(expression)) {
      combine_pattern(w, binary->getLeft(), offset, mask);
      combine_pattern(w, binary->getRight(), offset, mask);
    } else if (const auto* value = dynamic_cast<const ghidra::OperandValue*>(expression)) {
      combine_operand(w, *value->getConstructor()->getOperand(value->getIndex()), mask);
    } else if (const auto* field = dynamic_cast<const ghidra::TokenField*>(expression)) {
      const int first = field->getByteStart(), last = field->getByteEnd();
      const int start_bit = field->getBitStart() % 8, end_bit = field->getBitEnd() % 8;
      for (int i = first; i <= last; ++i) {
        int low = 0, high = 7;
        if (i == last) (big_endian_ ? low : high) = big_endian_ ? start_bit : end_bit;
        if (i == first) (big_endian_ ? high : low) = big_endian_ ? end_bit : start_bit;
        set(mask, static_cast<std::size_t>(i) + offset, static_cast<std::uint8_t>((0xff >> (7 - high + low)) << low));
      }
    }
  }

  /// combineSymbolMask: the operands a subtable's constructor prints.
  void combine_symbol(ghidra::ParserWalker& w, Mask& mask) {
    const ghidra::Constructor* ct = w.getConstructor();
    for (const std::string& piece : ct->getPrintPieces()) {
      if (piece.size() >= 2 && piece[0] == '\n') combine_operand(w, *ct->getOperand(piece[1] - 'A'), mask);
    }
  }

  std::size_t length_;
  bool big_endian_;
  mutable Mask pattern_;
  std::map<std::string, Mask> groups_;
};

}  // namespace

std::uint64_t SleighDisassembler::unique_base() const { return impl_->sleigh.first_unique(); }

Result<InstructionMasks> SleighDisassembler::masks(std::span<const std::byte> bytes, std::uint64_t address,
                                                   std::span<const std::uint32_t> context) {
  impl_->image.set_window(bytes, address);
  FixedContext& ctx = impl_->context;
  ctx.use_defaults(ghidra::Address(impl_->sleigh.getDefaultCodeSpace(), address));
  for (std::size_t i = 0; i < context.size() && i < ctx.words.size(); ++i) ctx.words[i] = context[i];
  try {
    const ghidra::Address addr(impl_->sleigh.getDefaultCodeSpace(), address);
    ghidra::ParserContext* pos = impl_->sleigh.parseFresh(addr, ghidra::ParserContext::pcode);
    MaskTracer tracer(static_cast<std::size_t>(pos->getLength()), impl_->sleigh.isBigEndian());
    ghidra::ParserWalkerChange walker(pos);
    walker.baseState();
    pos->loadContext();  // as the parse began, for the replay
    InstructionMasks out;
    out.instruction = tracer.table(walker, impl_->sleigh.root_table(), true);
    out.pattern = tracer.pattern();
    // The mnemonic constructor: through the operands each constructor prints in its place.
    const ghidra::Constructor* ct = walker.getConstructor();
    while (ct->getFlowthruIndex() >= 0) {
      walker.pushOperand(ct->getFlowthruIndex());
      ct = walker.getConstructor();
    }
    if (ct->getFirstWhitespace() >= 0) {
      const auto& pieces = ct->getPrintPieces();
      for (std::size_t i = static_cast<std::size_t>(ct->getFirstWhitespace()) + 1; i < pieces.size(); ++i) {
        if (pieces[i].empty() || pieces[i][0] != '\n') continue;
        out.operands.push_back(tracer.operand(walker, *ct->getOperand(pieces[i][1] - 'A')));
      }
    }
    // An operand's bits say what it is, not which instruction this is.
    for (const std::vector<std::uint8_t>& operand : out.operands) {
      for (std::size_t i = 0; i < operand.size(); ++i) out.instruction[i] &= static_cast<std::uint8_t>(~operand[i]);
    }
    return out;
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Parse, e.explain);
  }
}

namespace {

ConstructorNode tree_of(const ghidra::ConstructState* st, SectionedSleigh& sleigh) {
  ConstructorNode node;
  if (st == nullptr || st->ct == nullptr) return node;
  node.table = static_cast<int>(st->ct->getParent()->getId());
  node.constructor = static_cast<int>(st->ct->getId());
  node.table_name = st->ct->getParent()->getName();
  node.file = sleigh.source_file(st->ct->getSrcIndex());
  node.line = st->ct->getLineno();
  for (int i = 0; i < st->ct->getNumOperands(); ++i) node.operands.push_back(tree_of(st->resolve[i], sleigh));
  return node;
}

}  // namespace

Result<ConstructorNode> SleighDisassembler::constructor_tree(std::span<const std::byte> bytes, std::uint64_t address, std::span<const std::uint32_t> context) {
  impl_->image.set_window(bytes, address);
  FixedContext& ctx = impl_->context;
  ctx.use_defaults(ghidra::Address(impl_->sleigh.getDefaultCodeSpace(), address));
  for (std::size_t i = 0; i < context.size() && i < ctx.words.size(); ++i) ctx.words[i] = context[i];
  try {
    const ghidra::Address addr(impl_->sleigh.getDefaultCodeSpace(), address);
    ghidra::ParserContext* pos = impl_->sleigh.parseFresh(addr, ghidra::ParserContext::disassembly);
    ghidra::ParserWalkerChange walker(pos);
    walker.baseState();
    return tree_of(walker.getPoint(), impl_->sleigh);
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Parse, e.explain);
  }
}

Result<DecodedInstruction> SleighDisassembler::decode(std::span<const std::byte> bytes, std::uint64_t address,
                                                      std::span<const std::uint32_t> context, bool in_delay_slot) {
  impl_->image.set_window(bytes, address);
  FixedContext& ctx = impl_->context;
  ctx.use_defaults(ghidra::Address(impl_->sleigh.getDefaultCodeSpace(), address));
  for (std::size_t i = 0; i < context.size() && i < ctx.words.size(); ++i) ctx.words[i] = context[i];
  DecodedInstruction out;
  try {
    const ghidra::Address addr(impl_->sleigh.getDefaultCodeSpace(), address);
    ghidra::ParserContext* pos = impl_->sleigh.parseFresh(addr, ghidra::ParserContext::pcode);
    out.length = pos->getLength();
    ghidra::ParserWalkerChange walker(pos);
    walker.baseState();
    std::ostringstream mnemonic;
    walker.getConstructor()->printMnemonic(mnemonic, walker);
    out.mnemonic = (in_delay_slot ? "_" : "") + mnemonic.str();
    // The mnemonic constructor: through the operands each constructor prints in its place.
    const ghidra::Constructor* ct = walker.getConstructor();
    while (ct != nullptr && ct->getFlowthruIndex() >= 0) {
      walker.pushOperand(ct->getFlowthruIndex());
      ct = walker.getConstructor();
    }
    if (ct == nullptr) return fail(Errc::Unsupported, "no mnemonic constructor");
    std::vector<int> order;
    if (ct->getFirstWhitespace() >= 0) {
      const auto& pieces = ct->getPrintPieces();
      for (std::size_t i = static_cast<std::size_t>(ct->getFirstWhitespace()) + 1; i < pieces.size(); ++i) {
        if (!pieces[i].empty() && pieces[i][0] == '\n') order.push_back(pieces[i][1] - 'A');
      }
    }
    OperandPrinter printer(walker);
    for (int index : order) {
      std::vector<OperandElement> list;
      printer.operand(*ct->getOperand(index), list);
      out.operands.push_back(std::move(list));
      out.operand_handles.push_back(to_handle(walker.getFixedHandle(index)));
      AddCollector adds;
      const ghidra::TripleSymbol* triple = ct->getOperand(index)->getDefiningSymbol();
      if (triple != nullptr && triple->getType() == ghidra::SleighSymbol::subtable_symbol) {
        walker.pushOperand(index);
        try {
          impl_->sleigh.operandPcode(walker, adds, addr);
        } catch (const ghidra::LowlevelError&) {
          adds.adds.clear();  // Java's getPcode(opIndex) gives no p-code when building fails
          adds.outputs.clear();
          adds.sums.clear();
        }
        walker.popOperand();
      }
      out.operand_adds.push_back(std::move(adds.adds));
      out.operand_outputs.push_back(std::move(adds.outputs));
      out.operand_sums.push_back(std::move(adds.sums));
    }
    for (std::size_t i = 0; i <= order.size(); ++i) out.separators.push_back(separator(*ct, static_cast<int>(i)));
    ghidra::ParserWalker flows_walker(pos);
    flows_walker.baseState();
    walk_flows(flows_walker, -1, out.flow_records, out.delay_slot_bytes, out.cross_builds, 0);
    {
      ghidra::ParserWalker tree(pos);
      tree.baseState();
      out.shape = 0xcbf29ce484222325ULL;
      hash_constructors(tree, out.shape, 0);
    }
    out.flow_type = flows_type_name(out.flow_records);
    std::vector<ghidra::ParserContext::Commit> commits;
    pos->listCommits(commits);
    for (const ghidra::ParserContext::Commit& c : commits) out.commits.push_back({c.addr.getOffset(), c.num, c.mask, c.value, c.flow});
    // The named sections' flows, for crossbuilds that take them.
    const int sections = static_cast<int>(impl_->sleigh.sections());
    for (int sec = 0; sec < sections; ++sec) {
      ghidra::ParserWalker w(pos);
      w.baseState();
      int delay = 0;
      bool cross = false;
      out.section_flow_records.emplace_back();
      walk_flows(w, sec, out.section_flow_records.back(), delay, cross, 0);
    }
  } catch (const ghidra::BadDataError& e) {
    return fail(Errc::Parse, e.explain);
  } catch (const ghidra::UnimplError& e) {
    return fail(Errc::Unsupported, e.explain);
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Internal, e.explain);
  }
  return out;
}

Result<std::vector<PcodeOpData>> SleighDisassembler::pcode(std::span<const std::byte> bytes, std::uint64_t address,
                                                           std::span<const std::uint32_t> context, int flow_override) {
  impl_->image.set_window(bytes, address);
  FixedContext& ctx = impl_->context;
  ctx.use_defaults(ghidra::Address(impl_->sleigh.getDefaultCodeSpace(), address));
  for (std::size_t i = 0; i < context.size() && i < ctx.words.size(); ++i) ctx.words[i] = context[i];
  OpCollector collect;
  try {
    const ghidra::Address addr(impl_->sleigh.getDefaultCodeSpace(), address);
    ghidra::ParserContext* pos = impl_->sleigh.parseFresh(addr, ghidra::ParserContext::pcode);
    // SleighInstructionPrototype.getPcode: a constructor without semantics is UNIMPLEMENTED before
    // anything else, a delay slot included (which oneInstruction would read first).
    if (pos != nullptr) {
      ghidra::ParserWalker walker(pos);
      walker.baseState();
      if (walker.getConstructor() != nullptr && walker.getConstructor()->getTempl() == nullptr) {
        return std::vector<PcodeOpData>{{"UNIMPLEMENTED", 0, std::nullopt, {}}};
      }
    }
    impl_->sleigh.setFlowOverride(flow_override);
    impl_->sleigh.oneInstruction(collect, addr);
    impl_->sleigh.setFlowOverride(0);
  } catch (const ghidra::LowlevelError&) {
    impl_->sleigh.setFlowOverride(0);
    // SleighInstructionPrototype.getPcode: an instruction without semantics, or whose p-code
    // can't be made (a delay slot that doesn't parse), is one UNIMPLEMENTED op.
    return std::vector<PcodeOpData>{{"UNIMPLEMENTED", 0, std::nullopt, {}}};
  }
  return std::move(collect.ops);
}

Result<std::vector<Instruction>> SleighDisassembler::disassemble(std::span<const std::byte> bytes,
                                                                 std::uint64_t address,
                                                                 std::size_t max_instructions) {
  std::vector<Instruction> out;
  impl_->image.set_window(bytes, address);
  impl_->context.use_defaults(ghidra::Address(impl_->sleigh.getDefaultCodeSpace(), address));
  ghidra::AddrSpace* space = impl_->sleigh.getDefaultCodeSpace();
  std::uint64_t pc = address;
  const std::uint64_t end = address + bytes.size();

  while (out.size() < max_instructions && pc < end) {
    CaptureEmit emit;
    try {
      const ghidra::Address addr(space, pc);
      const int len = impl_->sleigh.printAssembly(emit, addr);
      if (len <= 0 || pc + static_cast<std::uint64_t>(len) > end) {
        break;  // truncated final instruction
      }
      out.push_back({pc, static_cast<std::uint32_t>(len), emit.mnemonic, emit.body});
      pc += static_cast<std::uint64_t>(len);
    } catch (const ghidra::BadDataError&) {
      break;  // undecodable bytes end the run
    } catch (const ghidra::UnimplError& e) {
      return fail(Errc::Unsupported, e.explain);
    } catch (const ghidra::LowlevelError& e) {
      return fail(Errc::Internal, e.explain);
    }
  }
  return out;
}

std::vector<SpaceInfo> SleighDisassembler::spaces() const {
  std::vector<SpaceInfo> out;
  const ghidra::Sleigh& sl = impl_->sleigh;
  for (int i = 0; i < sl.numSpaces(); ++i) {
    const ghidra::AddrSpace* sp = sl.getSpace(i);
    if (sp == nullptr) continue;
    SpaceInfo info;
    info.name = sp->getName();
    switch (sp->getType()) {
      case ghidra::IPTR_CONSTANT: info.kind = SpaceInfo::Kind::Constant; break;
      case ghidra::IPTR_PROCESSOR: info.kind = SpaceInfo::Kind::Processor; break;
      case ghidra::IPTR_SPACEBASE: info.kind = SpaceInfo::Kind::SpaceBase; break;
      case ghidra::IPTR_INTERNAL: info.kind = SpaceInfo::Kind::Internal; break;
      default: info.kind = SpaceInfo::Kind::Other; break;
    }
    info.index = sp->getIndex();
    info.addr_size = sp->getAddrSize();
    info.word_size = sp->getWordSize();
    info.delay = sp->getDelay();
    info.big_endian = sp->isBigEndian();
    out.push_back(std::move(info));
  }
  return out;
}

bool SleighDisassembler::has_sections() const { return impl_->sleigh.sections() != 0; }

std::vector<std::string> SleighDisassembler::user_op_names() const {
  std::vector<std::string> names;
  impl_->sleigh.getUserOpNames(names);
  return names;
}

std::vector<RegisterDef> SleighDisassembler::registers() const {
  std::vector<RegisterDef> out;
  const ghidra::Sleigh& sl = impl_->sleigh;
  const bool big = language_.endian == "big";
  for (ghidra::uintm id = 0;; ++id) {
    ghidra::SleighSymbol* sym = nullptr;
    try {
      sym = sl.findSymbol(id);
    } catch (const ghidra::LowlevelError&) {
      break;  // past the last symbol
    }
    if (sym == nullptr) continue;
    switch (sym->getType()) {
      case ghidra::SleighSymbol::varnode_symbol: {
        const auto& vn = static_cast<ghidra::VarnodeSymbol*>(sym)->getFixedVarnode();
        if (vn.space == nullptr || vn.space->getType() != ghidra::IPTR_PROCESSOR) break;
        out.push_back({.name = sym->getName(), .space = vn.space->getName(), .offset = vn.offset,
                       .size = static_cast<int>(vn.size), .lsb = 0, .bit_length = static_cast<int>(8 * vn.size),
                       .big_endian = big});
        break;
      }
      case ghidra::SleighSymbol::varnodelist_symbol: {
        auto* field = dynamic_cast<ghidra::ContextField*>(static_cast<ghidra::VarnodeListSymbol*>(sym)->getPatternValue());
        if (field == nullptr) break;
        RegisterDef r;
        r.name = sym->getName();
        r.size = field->getEndBit() / 8 + 1;
        r.lsb = 8 * r.size - field->getEndBit() - 1;
        r.bit_length = field->getEndBit() - field->getStartBit() + 1;
        r.big_endian = true;
        r.context = true;
        r.at_context_address = true;
        out.push_back(std::move(r));
        break;
      }
      case ghidra::SleighSymbol::context_symbol: {
        auto* ctx = static_cast<ghidra::ContextSymbol*>(sym);
        auto* field = dynamic_cast<ghidra::ContextField*>(ctx->getPatternValue());
        if (field == nullptr || ctx->getVarnode() == nullptr) break;
        const auto& vn = ctx->getVarnode()->getFixedVarnode();
        out.push_back({.name = sym->getName(), .space = vn.space->getName(), .offset = vn.offset,
                       .size = static_cast<int>(vn.size), .lsb = static_cast<int>(8 * vn.size) - field->getEndBit() - 1,
                       .bit_length = field->getEndBit() - field->getStartBit() + 1, .big_endian = true,
                       .context = true, .follows_flow = ctx->getFlow()});
        break;
      }
      default: break;
    }
  }
  return out;
}

std::string SleighDisassembler::default_space() const {
  const ghidra::AddrSpace* sp = impl_->sleigh.getDefaultCodeSpace();
  return sp == nullptr ? std::string() : sp->getName();
}

namespace {

/// SpecXmlUtils.decodeBoolean.
bool spec_boolean(std::string_view text) { return !text.empty() && std::string_view("tTyY1").find(text[0]) != std::string_view::npos; }

}  // namespace

namespace {

/// SymbolUtilities.validateName, for the ASCII names a pspec has: not empty, not too long, no
/// control characters or spaces.
bool valid_symbol_name(const std::string& name) {
  constexpr std::size_t kMaxSymbolNameLength = 2000;
  if (name.empty() || name.size() > kMaxSymbolNameLength) return false;
  return std::ranges::none_of(name, [](char c) {
    const auto b = static_cast<unsigned char>(c);
    return b <= 0x20 || b == 0x7f;
  });
}

}  // namespace

Result<ProcessorSpecInfo> read_processor_spec(const fs::path& pspec) {
  ProcessorSpecInfo info;
  if (pspec.empty()) return info;
  try {
    ghidra::DocumentStorage store;
    const ghidra::Element* root = detail::open_document(store, pspec.string())->getRoot();
    // readRemainingSpecification stops at the first XmlParseException; segmented_address comes
    // from readInitialDescription, which reads it wherever it is.
    bool stopped = false;
    for (const ghidra::Element* el : root->getChildren()) {
      if (el->getName() == "segmented_address") {
        std::string type = attr(*el, "type");
        info.segmented = SegmentedAddress{attr(*el, "space"), type.empty() ? "real" : type};
      } else if (stopped) {
        continue;
      } else if (el->getName() == "programcounter") {
        info.program_counter = attr(*el, "register");
      } else if (el->getName() == "data_space") {
        info.data_space = attr(*el, "space");
      } else if (el->getName() == "register_data") {
        for (const ghidra::Element* reg : el->getChildren()) {
          if (reg->getName() != "register") continue;
          std::string name = attr(*reg, "name");
          if (auto rename = opt_attr(*reg, "rename")) {
            info.renames.emplace_back(name, *rename);
            name = *rename;
          }
          if (auto alias = opt_attr(*reg, "alias")) info.aliases.emplace_back(name, *alias);
          if (auto hidden = opt_attr(*reg, "hidden"); hidden && spec_boolean(*hidden)) info.hidden.push_back(name);
          if (auto marked = opt_attr(*reg, "volatile"); marked && spec_boolean(*marked)) info.volatile_registers.push_back(name);
        }
      } else if (el->getName() == "volatile") {
        for (const ghidra::Element* range : el->getChildren()) {
          if (range->getName() != "range") continue;
          info.volatile_ranges.push_back({attr(*range, "space"), std::stoull(attr(*range, "first"), nullptr, 0), std::stoull(attr(*range, "last"), nullptr, 0)});
        }
      } else if (el->getName() == "default_symbols") {
        for (const ghidra::Element* symbol : el->getChildren()) {
          if (symbol->getName() != "symbol") continue;
          ProcessorSpecInfo::VolatileSymbol out;
          out.address = attr(*symbol, "address");
          if (auto size = opt_attr(*symbol, "size")) out.size = std::stoi(*size, nullptr, 0);
          if (auto marked = opt_attr(*symbol, "volatile")) out.marked = spec_boolean(*marked);
          if (auto entry = opt_attr(*symbol, "entry")) out.entry = spec_boolean(*entry);
          if (auto type = opt_attr(*symbol, "type")) out.type = *type;
          out.name = attr(*symbol, "name");
          out.description = opt_attr(*symbol, "description");
          // AddressLabelInfo: SymbolUtilities.validateName, or the rest of the pspec isn't read.
          if (!valid_symbol_name(out.name)) {
            info.parse_error = "invalid symbol definition: " + out.name;
            stopped = true;
            break;
          }
          info.default_symbols.push_back(std::move(out));
        }
      } else if (el->getName() == "default_memory_blocks") {
        for (const ghidra::Element* block : el->getChildren()) {
          if (block->getName() != "memory_block") continue;
          ProcessorSpecInfo::MemoryBlockSpec out;
          out.name = attr(*block, "name");
          out.start_address = attr(*block, "start_address");
          out.length = attr(*block, "length");
          out.initialized = opt_attr(*block, "initialized");
          out.overlay = opt_attr(*block, "overlay");
          out.mode = opt_attr(*block, "mode");
          out.bit_mapped_address = opt_attr(*block, "bit_mapped_address");
          out.byte_mapped_address = opt_attr(*block, "byte_mapped_address");
          info.default_memory_blocks.push_back(std::move(out));
        }
      } else if (el->getName() == "context_data") {
        read_context_data(*el, info.context);
      } else if (el->getName() == "properties") {
        for (const ghidra::Element* prop : el->getChildren()) {
          if (prop->getName() == "property") info.properties[attr(*prop, "key")] = attr(*prop, "value");
        }
      }
    }
  } catch (const ghidra::DecoderError& e) {
    return fail(Errc::Parse, pspec.string() + ": " + e.explain);
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Parse, pspec.string() + ": " + e.explain);
  }
  return info;
}

Result<std::optional<SegmentedAddress>> read_segmented_address(const fs::path& pspec) {
  auto info = read_processor_spec(pspec);
  if (!info) return std::unexpected(info.error());
  return info->segmented;
}

Result<XmlNode> read_xml(const fs::path& file) {
  try {
    ghidra::DocumentStorage store;
    return xml_node(*detail::open_document(store, file.string())->getRoot());
  } catch (const ghidra::DecoderError& e) {
    return fail(Errc::Parse, file.string() + ": " + e.explain);
  }
}

std::string_view pcode_op_name(int code) {
  // PcodeOp.getMnemonic. libsla's table is Sleigh's, which has its template directives where the
  // decompiler has ops, stops one short, and has an old name for ZPULL.
  switch (code) {
    case 0: return "UNIMPLEMENTED";
    case ghidra::CPUI_MULTIEQUAL: return "MULTIEQUAL";
    case ghidra::CPUI_INDIRECT: return "INDIRECT";
    case ghidra::CPUI_PTRADD: return "PTRADD";
    case ghidra::CPUI_PTRSUB: return "PTRSUB";
    case ghidra::CPUI_ZPULL: return "ZPULL";
    case ghidra::CPUI_SPULL: return "SPULL";
    case 45: return "INVALID_OP";  // an unused slot
    default: break;
  }
  if (code < 0 || code >= ghidra::CPUI_MAX) return "INVALID_OP";
  return ghidra::get_opname(static_cast<ghidra::OpCode>(code));
}

Result<XmlNode> parse_xml(const std::string& text) {
  try {
    ghidra::DocumentStorage store;
    std::istringstream in(text);
    return xml_node(*detail::parse_document(store, in)->getRoot());
  } catch (const ghidra::DecoderError& e) {
    return fail(Errc::Parse, "XML: " + e.explain);
  }
}

Result<CompilerSpecInfo> read_compiler_spec(const fs::path& cspec) {
  CompilerSpecInfo info;
  try {
    ghidra::DocumentStorage store;
    const ghidra::Element* root = detail::open_document(store, cspec.string())->getRoot();
    for (const ghidra::Element* el : root->getChildren()) {
      if (el->getName() == "context_data") read_context_data(*el, info.context);
      if (el->getName() == "callfixup") info.call_fixups.push_back(attr(*el, "name"));
      if (el->getName() == "stackpointer") {
        info.stack_pointer = attr(*el, "register");
        info.stack_space = attr(*el, "space");
        info.stack_grows_negative = attr(*el, "growth") != "positive";
        // BasicCompilerSpec.getBooleanValue: "1" or "true" in any case.
        std::string rj = attr(*el, "reversejustify");
        std::ranges::transform(rj, rj.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        info.stack_reverse_justify = rj == "1" || rj == "true";
      }
      const std::string& n = el->getName();
      if (n == "default_proto" || n == "prototype" || n == "modelalias" || n == "resolveprototype") {
        info.prototypes.push_back(xml_node(*el));
      }
      if (n == "eval_current_prototype") info.eval_current = attr(*el, "name");
      if (el->getName() != "data_organization") continue;
      // <pointer_size value="4"/> and the like; nested lists (size_alignment_map) wait.
      for (const ghidra::Element* field : el->getChildren()) {
        const std::string v = attr(*field, "value");
        if (!v.empty()) info.data_organization[field->getName()] = static_cast<int>(std::strtol(v.c_str(), nullptr, 0));
      }
    }
  } catch (const ghidra::DecoderError& e) {
    return fail(Errc::Parse, cspec.string() + ": " + e.explain);
  } catch (const ghidra::LowlevelError& e) {
    return fail(Errc::Parse, cspec.string() + ": " + e.explain);
  }
  return info;
}

int sla_format_version() { return ghidra::sla::FORMAT_VERSION; }

Result<int> read_sla_format_version(const fs::path& sla_file) {
  std::ifstream in(sla_file, std::ios::binary);
  char header[4] = {};
  if (!in.read(header, sizeof header)) {
    return fail(Errc::Io, "cannot read header of " + sla_file.string());
  }
  if (std::memcmp(header, "sla", 3) != 0) {
    return fail(Errc::Parse, sla_file.string() + " is not a .sla file");
  }
  return static_cast<unsigned char>(header[3]);
}

}  // namespace geryon::lang
