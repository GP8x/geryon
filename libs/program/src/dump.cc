#include "geryon/program/dump.hh"

#include <algorithm>
#include <tuple>
#include <functional>
#include <map>
#include <optional>

#include "geryon/base/hash.hh"
#include "geryon/base/json_line.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/lang/sleigh.hh"
#include "geryon/program/instructions.hh"
#include "geryon/program/markup.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"

namespace geryon::program {

namespace {

// The oracle leaves these out: they depend on the run (dates, paths, versions, timings).
bool volatile_option(const std::string& name) {
  return name == "Date Created" || name == "Executable Location" || name == "FSRL" ||
         name == "Created With Ghidra Version" || name.starts_with("Analysis Times");
}

void opt_str(JsonLine& l, const std::optional<std::string>& s) {
  if (s) {
    l.str(*s);
  } else {
    l.raw("null");
  }
}

std::string hex_digest(Sha256& h) {
  const auto d = h.finish();
  return to_hex(std::as_bytes(std::span(d)));
}

Result<std::string> block_digest(const Program& p, const MemoryBlock& b) {
  Sha256 h;
  std::vector<std::byte> buf(1 << 16);
  for (std::uint64_t off = 0; off < b.length; off += buf.size()) {
    const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(buf.size(), b.length - off));
    if (auto r = p.read_block(b, off, std::span(buf).first(n)); !r) return std::unexpected(r.error());
    h.update(std::span<const std::byte>(buf).first(n));
  }
  return hex_digest(h);
}

Result<std::string> file_bytes_digest(const Program& p, const FileBytes& fb, bool modified) {
  Sha256 h;
  std::vector<std::byte> buf(1 << 16);
  const auto size = static_cast<std::uint64_t>(fb.size);
  for (std::uint64_t off = 0; off < size; off += buf.size()) {
    const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(buf.size(), size - off));
    if (auto r = p.read_file_bytes(fb, off, std::span(buf).first(n), modified); !r) return std::unexpected(r.error());
    h.update(std::span<const std::byte>(buf).first(n));
  }
  return hex_digest(h);
}

class Dumper {
 public:
  Dumper(const Program& p, std::FILE* out, const DumpOptions& o) : p_(p), l_(out), o_(o) {}

  int run() {
    section("program", "program", [&] { return program(); });
    section("blocks", "block", [&] { return blocks(); });
    section("instructions", "insn", [&] { return instructions(); });
    section("pcode", "pcode", [&] { return pcode(); });
    section("data", "data", [&] { return data(); });
    section("symbols", "symbol", [&] { return symbols(); });
    section("namespaces", "namespace", [&] { return namespaces(); });
    section("functions", "function", [&] { return functions(); });
    section("references", "ref", [&] { return references(); });
    section("entries", "entry", [&] { return entries(); });
    section("types", "type", [&] { return types(); });
    section("comments", "comment", [&] { return comments(); });
    section("comment history", "comhist", [&] { return comment_history(); });
    if (o_.label_history) section("label history", "labelhist", [&] { return label_history(); });
    section("bookmarks", "bookmark", [&] { return bookmarks(); });
    section("equates", "equate", [&] { return equates(); });
    section("tags", "tag", [&] { return tags(); });
    section("relocations", "reloc", [&] { return relocations(); });
    section("tree", "fragment", [&] { return tree(); });
    section("context", "context", [&] { return context(); });
    section("options", "option", [&] { return options(); });
    section("properties", "prop", [&] { return properties(); });
    section("colors", "color", [&] { return colors(); });
    section("sources", "srcfile", [&] { return sources(); });
    return errors_;
  }

 private:
  bool wanted(const std::string& kind) const { return o_.kinds.empty() || o_.kinds.contains(kind); }

  void section(const char* name, const std::string& kind, const std::function<Result<void>()>& f) {
    if (!wanted(kind)) return;
    if (auto r = f(); !r) {
      ++errors_;
      l_.raw("{").key("t").str("error").key("section").str(name).key("message").str(r.error().message).raw("}");
      l_.end();
    }
  }

  Result<void> program() {
    l_.raw("{").key("t").str("program").key("phase").str(o_.phase).key("name").str(p_.name());
    l_.key("language").str(p_.language_id()).key("compiler").str(p_.compiler_spec_id());
    l_.key("image_base").str(p_.image_base().str()).key("format");
    opt_str(l_, p_.option("Program Information", "Executable Format"));
    l_.key("sha256");
    opt_str(l_, p_.option("Program Information", "Executable SHA256"));
    l_.key("pointer_size").num(p_.pointer_size()).key("big_endian").boolean(p_.big_endian()).raw("}");
    l_.end();
    return {};
  }

  Result<void> blocks() {
    for (const MemoryBlock& b : p_.blocks()) {
      const auto f = b.flags;
      std::string perm = {(f & MemoryBlock::Read) ? 'r' : '-', (f & MemoryBlock::Write) ? 'w' : '-',
                          (f & MemoryBlock::Execute) ? 'x' : '-'};
      l_.raw("{").key("t").str("block").key("name").str(b.name).key("start").str(b.start.str());
      l_.key("end").str(b.end().str()).key("size").num(static_cast<std::int64_t>(b.length)).key("perm").str(perm);
      l_.key("init").boolean(b.initialized()).key("type").str(b.type_name()).key("overlay").boolean(b.start.space->is_overlay());
      l_.key("volatile").boolean((f & MemoryBlock::Volatile) != 0).key("artificial").boolean((f & MemoryBlock::Artificial) != 0);
      l_.key("source");
      opt_str(l_, b.source);
      l_.key("comment");
      opt_str(l_, b.comment);
      l_.key("sources").raw("[");
      bool first = true;
      for (const SubBlock& s : b.subs) {
        l_.raw(first ? "{" : ",{");
        first = false;
        l_.key("start").str(Address{b.start.space, b.start.offset + s.offset}.str()).key("len").num(static_cast<std::int64_t>(s.length));
        if (s.type == SubBlock::FileBytes) {
          auto fb = std::ranges::find(p_.file_bytes(), static_cast<std::int64_t>(s.int_data), &FileBytes::id);
          if (fb != p_.file_bytes().end()) l_.key("file").str(fb->name).key("offset").num(s.long_data);
        } else if (s.type == SubBlock::BitMapped || s.type == SubBlock::ByteMapped) {
          l_.key("mapped").str(p_.decode(s.long_data).str());
          if (s.type == SubBlock::ByteMapped) {
            // ByteMappingScheme.toString(): 0 means 1:1; else bits 7-13 mapped, 0-6 source bytes.
            const int mapped = s.int_data == 0 ? 1 : (s.int_data >> 7) & 0x7f;
            const int source = s.int_data == 0 ? 1 : s.int_data & 0x7f;
            l_.key("scheme").str(source <= 1 ? std::string("1:1 mapping")
                                             : std::to_string(mapped) + ":" + std::to_string(source) + " mapping");
          }
        }
        l_.raw("}");
      }
      l_.raw("]").key("sha256");
      if (b.initialized()) {
        auto d = block_digest(p_, b);
        if (!d) return std::unexpected(d.error());
        l_.str(*d);
      } else {
        l_.raw("null");
      }
      l_.raw("}");
      l_.end();
    }
    for (const FileBytes& fb : p_.file_bytes()) {
      auto orig = file_bytes_digest(p_, fb, false);
      if (!orig) return std::unexpected(orig.error());
      auto mod = file_bytes_digest(p_, fb, true);
      if (!mod) return std::unexpected(mod.error());
      l_.raw("{").key("t").str("filebytes").key("name").str(fb.name).key("offset").num(fb.file_offset);
      l_.key("size").num(fb.size).key("original_sha256").str(*orig).key("modified_sha256").str(*mod).raw("}");
      l_.end();
    }
    return {};
  }

  // getAllSymbols(false): stored symbols with an address, variables aside; the oracle
  // then sorts them by address text and path.
  Result<void> symbols() {
    auto table = SymbolTable::load(p_);
    if (!table) return std::unexpected(table.error());
    struct Row {
      std::string a, path, line;
    };
    std::vector<Row> rows;
    for (const Symbol& s : table->all()) {
      if (!s.address.valid() || s.address.space->type == SpaceType::Variable) continue;
      Row row{s.address.str(), table->path(s), {}};
      l_.raw("{").key("t").str("symbol").key("id").num(s.id).key("name").str(table->name(s)).key("path").str(row.path);
      l_.key("a").str(row.a).key("kind").str(table->type_name(s)).key("source").str(table->source_name(s.source));
      l_.key("primary").boolean(table->primary(s)).key("external").boolean(table->external(s));
      l_.key("global").boolean(s.parent == 0).raw("}");
      row.line = l_.take();
      rows.push_back(std::move(row));
    }
    std::ranges::stable_sort(rows, [](const Row& x, const Row& y) { return std::tie(x.a, x.path) < std::tie(y.a, y.path); });
    for (const Row& r : rows) l_.put(r.line);
    return {};
  }

  std::string ref_type_name(int value) const {
    for (const auto& e : p_.profile().ref_types) {
      if (e.id == value) return std::string(e.name);
    }
    return "?";
  }

  // getReferenceSourceIterator(memory): sources inside memory, in address order; each
  // source's references sorted by target text, operand and type name, as the oracle sorts.
  // Namespaces, classes and libraries, which symbols() leaves out for having no address:
  // the global namespace first, always, as OracleDump writes it, then by path and id.
  Result<void> namespaces() {
    auto table = SymbolTable::load(p_);
    if (!table) return std::unexpected(table.error());
    l_.put(R"({"t":"namespace","id":0,"name":"Global","path":"Global","kind":"Global","source":"DEFAULT","external":false})" "\n");
    struct Row {
      std::string path;
      std::int64_t id;
      std::string line;
    };
    std::vector<Row> rows;
    for (const Symbol& s : table->all()) {
      if (s.type != table->namespace_type && s.type != table->class_type && s.type != table->library_type) continue;
      Row row{table->path(s), s.id, {}};
      l_.raw("{").key("t").str("namespace").key("id").num(s.id).key("name").str(table->name(s)).key("path").str(row.path);
      l_.key("kind").str(table->type_name(s)).key("source").str(table->source_name(s.source));
      l_.key("external").boolean(table->external(s)).raw("}");
      row.line = l_.take();
      rows.push_back(std::move(row));
    }
    std::ranges::stable_sort(rows, [](const Row& x, const Row& y) { return std::tie(x.path, x.id) < std::tie(y.path, y.id); });
    for (const Row& r : rows) l_.put(r.line);
    return {};
  }

  Result<void> instructions() {
    auto reader = InstructionReader::open(p_);
    if (!reader) return std::unexpected(reader.error());
    auto refs = ReferenceTable::load(p_);
    if (!refs) return std::unexpected(refs.error());
    auto m = type_manager();
    if (!m) return std::unexpected(m.error());
    auto t = symbol_table();
    if (!t) return std::unexpected(t.error());
    auto fm = FunctionManager::load(p_, **t, **m);
    if (!fm) return std::unexpected(fm.error());
    auto markup = OperandMarkup::create(p_, **t, *refs, *fm, **m, *reader);
    if (!markup) return std::unexpected(markup.error());
    const int fallthrough = compat::Profile::lookup(p_.profile().ref_types, "FALL_THROUGH").value_or(-1);
    static constexpr const char* kFlowOverrides[] = {"NONE", "BRANCH", "CALL", "CALL_RETURN", "RETURN"};
    for (const auto& [address, st] : reader->all()) {
      auto in = reader->get(st);
      if (!in) {
        ++errors_;
        l_.raw("{").key("t").str("error").key("section").str("instructions").key("a").str(st.address.str());
        l_.key("message").str(in.error().message).raw("}");
        l_.end();
        continue;
      }
      std::string bytes;
      if (const MemoryBlock* b = p_.block_at(in->address)) {
        std::vector<std::byte> buf(static_cast<std::size_t>(in->length));
        if (p_.read_block(*b, in->address.offset - b->start.offset, buf)) {
          static constexpr char kHex[] = "0123456789abcdef";
          for (std::byte x : buf) {
            bytes += kHex[static_cast<unsigned>(x) >> 4];
            bytes += kHex[static_cast<unsigned>(x) & 0xf];
          }
        }
      }
      l_.raw("{").key("t").str("insn").key("a").str(in->address.str()).key("len").num(in->length).key("bytes").str(bytes);
      l_.key("mnemonic").str(in->mnemonic).key("operands").raw("[");
      for (std::size_t i = 0; i < in->operands.size(); ++i) l_.raw(i ? "," : "").str(markup->operand(*in, i));
      l_.raw("]").key("text").str(in->text());
      if (in->fallthrough_overridden()) {
        l_.key("fallthrough");
        std::optional<Address> to;
        if (auto it = refs->from().find(in->address); it != refs->from().end()) {
          for (const Reference& r : it->second) {
            if (r.type == fallthrough) to = r.to;
          }
        }
        if (to) {
          l_.str(to->str());
        } else {
          l_.raw("null");
        }
      }
      const int fo = in->flow_override();
      if (fo != 0 && fo < 5) l_.key("flow_override").str(kFlowOverrides[fo]);
      l_.raw("}");
      l_.end();
    }
    return {};
  }

  /// Each instruction's raw p-code in the oracle's form (OraclePcode.java): "<out> = <OP>
  /// <in> …" with varnodes as "space:0x<offset>:<size>", "-" for no output.
  Result<void> pcode() {
    auto reader = InstructionReader::open(p_);
    if (!reader) return std::unexpected(reader.error());
    const auto vn = [](const lang::PcodeVarnode& v) {
      if (v.space_ref) return "space:" + v.space;
      char buf[32];
      std::snprintf(buf, sizeof buf, ":0x%llx:", static_cast<unsigned long long>(v.offset));
      return v.space + buf + std::to_string(v.size);
    };
    for (const auto& [address, st] : reader->all()) {
      auto ops = reader->pcode(st);
      if (!ops) {
        ++errors_;
        l_.raw("{").key("t").str("error").key("section").str("pcode").key("a").str(st.address.str());
        l_.key("message").str(ops.error().message).raw("}");
        l_.end();
        continue;
      }
      const auto texts = [&](const std::vector<lang::PcodeOpData>& list) {
        std::vector<std::string> out;
        for (const lang::PcodeOpData& op : list) {
          std::string text = (op.output ? vn(*op.output) : std::string("-")) + " = " + std::string(op.opcode);
          for (const auto& in : op.inputs) text += " " + vn(in);
          out.push_back(std::move(text));
        }
        return out;
      };
      const auto write = [&](const char* key, const std::vector<std::string>& list) {
        l_.key(key).raw("[");
        for (std::size_t i = 0; i < list.size(); ++i) l_.raw(i ? "," : "").str(list[i]);
        l_.raw("]");
      };
      const std::vector<std::string> raw = texts(*ops);
      l_.raw("{").key("t").str("pcode").key("a").str(st.address.str());
      write("raw", raw);
      // getPcode(true), where the listing's overrides change it.
      if ((st.flags & 0x0e) != 0) {
        if (auto ovr = reader->pcode(st, true); ovr && texts(*ovr) != raw) write("ovr", texts(*ovr));
      }
      l_.raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> references() {
    auto refs = ReferenceTable::load(p_);
    if (!refs) return std::unexpected(refs.error());
    auto table = SymbolTable::load(p_);
    if (!table) return std::unexpected(table.error());
    std::map<Address, const Symbol*> externals;
    for (const Symbol& s : table->all()) {
      if (s.address.valid() && s.address.space->type == SpaceType::External) externals.emplace(s.address, &s);
    }
    for (const auto& [from, list] : refs->from()) {
      if (p_.block_at(from) == nullptr) continue;
      struct Row {
        std::string to;
        int op;
        std::string type;
        const Reference* r;
      };
      std::vector<Row> rows;
      for (const Reference& r : list) rows.push_back({r.to.str(), r.op, ref_type_name(r.type), &r});
      std::ranges::stable_sort(rows, [](const Row& a, const Row& b) { return std::tie(a.to, a.op, a.type) < std::tie(b.to, b.op, b.type); });
      for (const Row& row : rows) {
        const Reference& r = *row.r;
        const SpaceType to_type = r.to.valid() ? r.to.space->type : SpaceType::None;
        const char* kind = to_type == SpaceType::External ? "external"
                           : to_type == SpaceType::Stack ? "stack"
                           : to_type == SpaceType::Register ? "register"
                           : r.offset ? "offset"
                           : r.shifted ? "shifted"
                                       : "memory";
        l_.raw("{").key("t").str("ref").key("from").str(from.str()).key("to").str(row.to).key("type").str(row.type);
        l_.key("op").num(r.op).key("source").str(table->source_name(r.source)).key("primary").boolean(r.primary);
        l_.key("kind").str(kind);
        if (to_type == SpaceType::External) {
          auto it = externals.find(r.to);
          std::string library = "<UNKNOWN>";
          std::string label;
          if (it != externals.end()) {
            label = table->name(*it->second);
            for (const Symbol* ns = table->find(it->second->parent); ns != nullptr; ns = table->find(ns->parent)) {
              if (ns->type == table->library_type) {
                library = ns->stored_name;
                break;
              }
              if (ns->parent == ns->id) break;
            }
          }
          l_.key("library").str(library).key("label").str(label);
        }
        l_.raw("}");
        l_.end();
      }
    }
    return {};
  }

  Result<void> entries() {
    auto refs = ReferenceTable::load(p_);
    if (!refs) return std::unexpected(refs.error());
    std::vector<std::string> as;
    for (const Address& a : refs->entry_points()) as.push_back(a.str());
    std::ranges::sort(as);
    for (const auto& a : as) {
      l_.raw("{").key("t").str("entry").key("a").str(a).raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> comments() {
    auto cs = p_.comments();
    if (!cs) return std::unexpected(cs.error());
    for (const Comment& c : *cs) {
      // getCommentAddressIterator(memory): a comment set where there's no memory isn't listed.
      if (p_.block_at(c.address) == nullptr) continue;
      l_.raw("{").key("t").str("comment").key("a").str(c.address.str()).key("kind").str(comment_kind_name(c.kind));
      l_.key("text").str(c.text).raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> comment_history() {
    auto hs = p_.comment_history();
    if (!hs) return std::unexpected(hs.error());
    for (const CommentHistoryEntry& h : *hs) {
      l_.raw("{").key("t").str("comhist").key("a").str(h.address.str()).key("kind").str(comment_kind_name(h.kind));
      l_.key("i").num(h.index).key("user").str(h.user).key("date").num(h.date).key("text");
      if (h.absent) {
        l_.raw("null");
      } else {
        l_.str(h.text);
      }
      l_.raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> label_history() {
    auto hs = p_.label_history();
    if (!hs) return std::unexpected(hs.error());
    static constexpr const char* kActions[] = {"ADD", "REMOVE", "RENAME"};
    for (const LabelHistoryEntry& h : *hs) {
      // OracleDump's a() of Address.NO_ADDRESS (an external's or a namespace's entry).
      l_.raw("{").key("t").str("labelhist").key("a").str(h.address.valid() ? h.address.str() : std::string("NO ADDRESS:0"));
      l_.key("action").str(h.action >= 0 && h.action <= 2 ? kActions[h.action] : "RENAME");
      l_.key("label").str(h.label).key("user").str(h.user).key("date").num(h.date).raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> bookmarks() {
    auto bs = p_.bookmarks();
    if (!bs) return std::unexpected(bs.error());
    std::vector<std::tuple<std::string, std::string, std::string, std::string>> rows;
    for (const Bookmark& b : *bs) rows.emplace_back(b.address.str(), b.type, b.category, b.comment);
    std::ranges::sort(rows);
    for (const auto& [a, type, category, comment] : rows) {
      l_.raw("{").key("t").str("bookmark").key("a").str(a).key("type").str(type).key("category").str(category);
      l_.key("comment").str(comment).raw("}");
      l_.end();
    }
    return {};
  }

  Result<const DataTypeManager*> type_manager() {
    if (!dtm_) {
      auto m = DataTypeManager::load(p_);
      if (!m) return std::unexpected(m.error());
      dtm_ = std::move(*m);
    }
    return &*dtm_;
  }

  Result<const SymbolTable*> symbol_table() {
    if (!symbols_) {
      auto t = SymbolTable::load(p_);
      if (!t) return std::unexpected(t.error());
      symbols_ = std::move(*t);
    }
    return &*symbols_;
  }

  void variable(const FunctionManager& fm, const DataTypeManager& dtm, const SymbolTable& st, const Variable& v, bool param) {
    l_.raw("{");
    if (param) l_.key("ordinal").num(v.ordinal);
    l_.key("name").str(v.name).key("type").str(var_type_path(dtm, fm.data_type(v)));
    l_.key("storage").str(storage_string(v.storage, p_.registers()));
    if (!param) l_.key("first_use").num(v.first_use);
    l_.key("source").str(st.source_name(v.source)).raw("}");
  }

  Result<void> functions() {
    auto m = type_manager();
    if (!m) return std::unexpected(m.error());
    const DataTypeManager& dtm = **m;
    auto t = symbol_table();
    if (!t) return std::unexpected(t.error());
    const SymbolTable& st = **t;
    auto fm = FunctionManager::load(p_, st, dtm);
    if (!fm) return std::unexpected(fm.error());
    for (const Function& f : fm->all()) {
      const Function& g = fm->resolved(f);
      const Variable ret = fm->return_value(f);
      const VarType ret_type = fm->data_type(ret, true);
      const std::vector<Variable> params = fm->parameters(f);
      const std::string cc = fm->convention_name(f);
      // FunctionDB.getPrototypeString(false, true).
      std::string sig = var_type_display(dtm, ret_type) + " ";
      if (cc != "unknown" && cc != "default") sig += cc + " ";
      sig += st.name(*f.symbol) + "(";
      for (std::size_t i = 0; i < params.size(); ++i) {
        sig += var_type_display(dtm, fm->data_type(params[i])) + " " + params[i].name;
        if (i + 1 < params.size() || g.varargs()) sig += ", ";
      }
      if (g.varargs()) {
        sig += "...";
      } else if (params.empty() && g.signature_source() != st.default_source) {
        sig += "void";
      }
      sig += ")";
      l_.raw("{").key("t").str("function").key("entry").str(f.entry.str()).key("name").str(st.name(*f.symbol));
      l_.key("path").str(st.path(*f.symbol)).key("external").boolean(f.external).key("signature").str(sig);
      l_.key("convention").str(cc).key("return_type").str(var_type_path(dtm, ret_type));
      l_.key("return_storage").str(storage_string(ret.storage, p_.registers())).key("params").raw("[");
      for (std::size_t i = 0; i < params.size(); ++i) {
        if (i) l_.raw(",");
        variable(*fm, dtm, st, params[i], true);
      }
      l_.raw("]").key("locals").raw("[");
      std::vector<std::pair<std::pair<std::string, std::string>, const Variable*>> locals;
      // FunctionDB.getLocalVariables: a thunk has none of its own.
      if (!f.thunked) {
        for (const Variable& v : f.locals) locals.push_back({{storage_string(v.storage, p_.registers()), v.name}, &v});
      }
      std::ranges::stable_sort(locals, {}, &decltype(locals)::value_type::first);
      for (std::size_t i = 0; i < locals.size(); ++i) {
        if (i) l_.raw(",");
        variable(*fm, dtm, st, *locals[i].second, false);
      }
      l_.raw("]").key("body").raw("[");
      for (std::size_t i = 0; i < f.body.size(); ++i) {
        l_.raw(i ? ",[" : "[").str(f.body[i].first.str()).raw(",").str(f.body[i].second.str()).raw("]");
      }
      l_.raw("]").key("thunk_of");
      const Function* th = f.thunked ? fm->find(*f.thunked) : nullptr;
      if (th != nullptr) {
        l_.str(th->entry.str());
      } else {
        l_.raw("null");
      }
      l_.key("noreturn").boolean(g.noreturn()).key("inline").boolean(g.is_inline()).key("varargs").boolean(g.varargs());
      l_.key("custom_storage").boolean(g.custom_storage()).key("signature_source").str(st.source_name(g.signature_source())).key("call_fixup");
      opt_str(l_, g.call_fixup);
      l_.key("purge").num(g.purge).key("tags").raw("[");
      for (std::size_t i = 0; i < f.tags.size(); ++i) l_.raw(i ? "," : "").str(f.tags[i]);
      const FunctionManager::Frame fr = fm->frame(f);
      l_.raw("]").key("frame").raw("{").key("size").num(fr.size).key("local_size").num(fr.local_size);
      l_.key("param_offset").num(fr.param_offset).key("return_offset").num(fr.return_offset).raw("}}");
      l_.end();
    }
    return {};
  }

  Result<void> data() {
    auto dtm = type_manager();
    if (!dtm) return std::unexpected(dtm.error());
    auto items = read_defined_data(p_, **dtm);
    if (!items) return std::unexpected(items.error());
    auto settings = DataSettings::load(p_);
    if (!settings) return std::unexpected(settings.error());
    for (const DefinedData& d : *items) {
      auto value = value_representation(p_, **dtm, *settings, o_.guid_names, d);
      if (!value) {
        ++errors_;
        l_.raw("{").key("t").str("error").key("section").str("data").key("a").str(d.address.str());
        l_.key("message").str(value.error().message).raw("}");
        l_.end();
        continue;
      }
      l_.raw("{").key("t").str("data").key("a").str(d.address.str()).key("len").num(d.length);
      l_.key("type").str((*dtm)->path(d.type)).key("value").str(*value).raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> types() {
    auto m = type_manager();
    if (!m) return std::unexpected(m.error());
    const DataTypeManager* dtm = *m;
    for (const DataTypeRecord* t : dtm->listed()) {
      l_.raw("{").key("t").str("type").key("path").str(dtm->path(t->id)).key("kind").str(type_kind(*t));
      l_.key("len").num(dtm->length(t->id)).key("align").num(dtm->alignment(t->id));
      l_.key("source_archive").str(dtm->source_archive_name(*t));
      switch (t->kind) {
        case TypeKind::Composite: {
          l_.key("packing").str(t->packing < 0 ? "DISABLED" : t->packing == 0 ? "DEFAULT" : "EXPLICIT").key("components").raw("[");
          bool first = true;
          for (const TypeComponent& c : t->components) {
            l_.raw(first ? "{" : ",{");
            first = false;
            const bool bitfield = (static_cast<std::uint64_t>(c.type) >> 56) == static_cast<std::uint64_t>(TypeKind::BitField);
            l_.key("offset").num(c.offset).key("len").num(c.length).key("name");
            // DataTypeComponentDB.getFieldName: blank names and zero-length bit-fields have none.
            const bool blank = !c.name || c.name->find_first_not_of(" \t\n\r\f\v") == std::string::npos;
            const bool zero_bits = bitfield && (c.type & 0xff) == 0;
            opt_str(l_, blank || zero_bits ? std::nullopt : c.name);
            l_.key("type").str(dtm->path(c.type));
            if (bitfield) {
              const int declared = static_cast<int>(c.type & 0xff);
              const int base_bits = 8 * std::max(0, dtm->length(c.type));
              l_.key("bit_offset").num(static_cast<int>((c.type >> 8) & 0xff)).key("bit_size").num(std::min(declared, base_bits));
            }
            l_.key("comment");
            opt_str(l_, c.comment);
            l_.raw("}");
          }
          l_.raw("]");
          break;
        }
        case TypeKind::Enum: {
          auto values = t->values;
          std::ranges::stable_sort(values, {}, &std::pair<std::string, std::int64_t>::first);
          l_.key("values").raw("{");
          for (std::size_t i = 0; i < values.size(); ++i) {
            if (i > 0 && values[i].first == values[i - 1].first) continue;
            l_.key(values[i].first).num(values[i].second);
          }
          l_.raw("}");
          break;
        }
        case TypeKind::Typedef: l_.key("base").str(dtm->path(t->target)); break;
        case TypeKind::Pointer:
          l_.key("target");
          if (t->target == -1) {
            l_.raw("null");
          } else {
            l_.str(dtm->path(t->target));
          }
          break;
        case TypeKind::Array: l_.key("element").str(dtm->path(t->target)).key("count").num(t->count); break;
        case TypeKind::FunctionDef: l_.key("prototype").str(dtm->prototype(*t)); break;
        default:
          if (t->builtin != nullptr && t->builtin->kind == "typedef") {
            l_.key("base").str(t->builtin->base);
          } else if (t->builtin != nullptr && t->builtin->kind == "pointer") {
            l_.key("target");
            if (t->builtin->base.empty()) {
              l_.raw("null");
            } else {
              l_.str(t->builtin->base);
            }
          }
          break;
      }
      l_.raw("}");
      l_.end();
    }
    return {};
  }

  static const char* type_kind(const DataTypeRecord& t) {
    switch (t.kind) {
      case TypeKind::Composite: return t.is_union ? "union" : "struct";
      case TypeKind::Enum: return "enum";
      case TypeKind::Typedef: return "typedef";
      case TypeKind::Pointer: return "pointer";
      case TypeKind::Array: return "array";
      case TypeKind::FunctionDef: return "function";
      default: return t.builtin != nullptr && t.builtin->kind == "typedef" ? "typedef"
                      : t.builtin != nullptr && t.builtin->kind == "pointer" ? "pointer"
                                                                              : "builtin";
    }
  }

  Result<void> equates() {
    auto es = p_.equates();
    if (!es) return std::unexpected(es.error());
    std::ranges::stable_sort(*es, {}, &Equate::name);
    for (const Equate& e : *es) {
      std::vector<std::pair<std::string, int>> refs;
      for (const EquateRef& r : e.refs) refs.emplace_back(r.address.str(), r.operand);
      std::ranges::sort(refs);
      l_.raw("{").key("t").str("equate").key("name").str(e.name).key("value").num(e.value).key("refs").raw("[");
      for (std::size_t i = 0; i < refs.size(); ++i) l_.raw(i ? ",[" : "[").str(refs[i].first).raw(",").num(refs[i].second).raw("]");
      l_.raw("]}");
      l_.end();
    }
    return {};
  }

  Result<void> tags() {
    auto ts = p_.function_tags();
    if (!ts) return std::unexpected(ts.error());
    std::ranges::stable_sort(*ts, {}, &FunctionTag::name);
    for (const FunctionTag& t : *ts) {
      l_.raw("{").key("t").str("tag").key("name").str(t.name).key("comment").str(t.comment).raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> tree() {
    auto fs = p_.tree_fragments();
    if (!fs) return std::unexpected(fs.error());
    for (const TreeFragment& f : *fs) {
      l_.raw("{").key("t").str("fragment").key("tree").str(f.tree).key("path").str(f.path).key("ranges").raw("[");
      for (std::size_t i = 0; i < f.ranges.size(); ++i) {
        l_.raw(i ? ",[" : "[").str(f.ranges[i].first.str()).raw(",").str(f.ranges[i].second.str()).raw("]");
      }
      l_.raw("]}");
      l_.end();
    }
    return {};
  }

  Result<void> relocations() {
    auto rs = p_.relocations();
    if (!rs) return std::unexpected(rs.error());
    for (const Relocation& r : *rs) {
      l_.raw("{").key("t").str("reloc").key("a").str(r.address.str()).key("type").num(r.type).key("values");
      if (r.values) {
        l_.raw("[");
        for (std::size_t i = 0; i < r.values->size(); ++i) {
          // Long.toHexString: two's complement, lower case.
          char buf[20];
          std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>((*r.values)[i]));
          l_.raw(i ? "," : "").str(buf);
        }
        l_.raw("]");
      } else {
        l_.raw("null");
      }
      l_.key("bytes");
      if (r.bytes) {
        l_.str(to_hex(*r.bytes));  // NumericUtilities.convertBytesToString: lower-case hex
      } else {
        l_.raw("null");
      }
      l_.key("symbol");
      opt_str(l_, r.symbol);
      l_.key("status").str(relocation_status_name(r.status)).key("len").num(r.bytes ? static_cast<std::int64_t>(r.bytes->size()) : 0);
      l_.raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> context() {
    auto regs = p_.register_context();
    if (!regs) return std::unexpected(regs.error());
    for (const RegisterContext& rc : *regs) {
      l_.raw("{").key("t").str("context").key("register").str(rc.name).key("ranges").raw("[");
      for (std::size_t i = 0; i < rc.ranges.size(); ++i) {
        const auto& r = rc.ranges[i];
        l_.raw(i ? ",[" : "[").str(r.first.str()).raw(",").str(r.last.str()).raw(",").str(r.value).raw("]");
      }
      l_.raw("]}");
      l_.end();
    }
    return {};
  }

  Result<void> properties() {
    auto values = p_.property_values();
    if (!values) return std::unexpected(values.error());
    for (const PropertyValue& v : *values) {
      l_.raw("{").key("t").str("prop").key("map").str(v.map).key("kind").str(property_kind_name(v.kind));
      l_.key("a").str(v.address.str()).key("value");
      switch (v.kind) {
        case PropertyValue::String: l_.str(v.text); break;
        case PropertyValue::Int:
        case PropertyValue::Long: l_.num(v.number); break;
        default: l_.raw("null"); break;
      }
      l_.raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> colors() {
    auto ranges = p_.color_ranges();
    if (!ranges) return std::unexpected(ranges.error());
    for (const ColorRange& r : *ranges) {
      l_.raw("{").key("t").str("color").key("first").str(r.first.str()).key("last").str(r.last.str()).key("rgba").num(r.rgba);
      l_.raw("}");
      l_.end();
    }
    return {};
  }

  Result<void> sources() {
    auto files = p_.source_files();
    if (!files) return std::unexpected(files.error());
    std::vector<const SourceFile*> sorted;
    for (const auto& f : *files) sorted.push_back(&f);
    std::ranges::stable_sort(sorted, {}, &SourceFile::path);
    for (const SourceFile* f : sorted) {
      l_.raw("{").key("t").str("srcfile").key("path").str(f->path).key("id_type").str(source_id_type_name(f->id_type));
      l_.key("id").str(f->id_string()).raw("}");
      l_.end();
    }
    auto entries = p_.source_map();
    if (!entries) return std::unexpected(entries.error());
    for (const SourceMapEntry& e : *entries) {
      auto f = std::ranges::find(*files, e.file_id, &SourceFile::id);
      l_.raw("{").key("t").str("srcmap").key("file").str(f == files->end() ? std::string() : f->path);
      l_.key("line").num(e.line).key("a").str(e.base.str()).key("len").num(static_cast<std::int64_t>(e.length)).raw("}");
      l_.end();
    }
    return {};
  }

  // Only the options the program stores; Ghidra also lists options its analyzers register
  // at run time, which no reader of the file can know (an allow-listed difference until
  // Geryon has analyzers).
  Result<void> options() {
    for (const char* list : {"Program Information", "Analyzers"}) {
      std::map<std::string, std::string> opts;
      for (const auto& o : p_.options()) {
        if (o.list == list && !volatile_option(o.name)) opts[o.name] = o.value;
      }
      // ProgramDB.registerProgramInformationOptions registers these on every open.
      if (std::string_view(list) == "Program Information") {
        opts.try_emplace("Executable Format", "unknown");
        opts.try_emplace("Preferred Root Namespace Category", "");
      }
      for (const auto& [name, value] : opts) {
        l_.raw("{").key("t").str("option").key("list").str(list).key("name").str(name).key("value").str(value).raw("}");
        l_.end();
      }
    }
    return {};
  }

  const Program& p_;
  std::optional<DataTypeManager> dtm_;
  std::optional<SymbolTable> symbols_;
  JsonLine l_;
  const DumpOptions& o_;
  int errors_ = 0;
};

}  // namespace

const std::set<std::string>& implemented_kinds() {
  static const std::set<std::string> kinds = {"program", "block",    "filebytes", "symbol",  "ref",
                                              "entry",   "comment",  "bookmark",  "equate",  "tag",
                                              "reloc",   "fragment", "option",    "srcfile", "srcmap",
                                              "type",    "prop",     "context",   "data",    "function",
                                              "insn",    "comhist",  "pcode",     "color",   "namespace"};
  return kinds;
}

int dump_jsonl(const Program& program, std::FILE* out, const DumpOptions& options) {
  return Dumper(program, out, options).run();
}

}  // namespace geryon::program
