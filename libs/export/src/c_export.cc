#include "c_export.hh"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <span>

#include "common.hh"
#include "geryon/base/version.hh"
#include "geryon/decomp/decompiler.hh"
#include "geryon/decomp/markup.hh"
#include "geryon/decomp/pool.hh"
#include "geryon/edit/c_header.hh"
#include "geryon/edit/data_type.hh"
#include "geryon/edit/editor.hh"
#include "geryon/export/c_helpers.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"

namespace geryon::exporting::detail {

namespace {

using program::Address;
using decomp::CToken;


/// A global a function's C uses: where it is, if the decompile says, and its declaration.
struct Global {
  std::optional<Address> at;
  std::string name, declaration;
};

/// What a function's decompile leaves for the files, made on the pool's thread.
struct Piece {
  bool prototype_only = false;  ///< no instruction at its entry: nothing to decompile
  std::string prototype;  ///< for the header, with its ';'
  std::string body;       ///< its C, or why there's none, as a comment
  std::vector<Global> globals;
  std::set<CHelper> helpers;
  bool failed = false;
};

/// What the pool's threads need to make a piece, all of it outliving them.
struct Context {
  const decomp::Ids* ids = nullptr;
  const program::AddressFactory* spaces = nullptr;
  bool cpp = false;
  const program::AddressSpace* data_space = nullptr;
};

std::string comment_line(bool cpp, const std::string& text) { return cpp ? "// " + text : "/* " + text + " */"; }

/// A comment of several lines, what would end it made harmless.
std::string comment_block(bool cpp, const std::vector<std::string>& lines) {
  std::string out;
  if (!cpp) out += "/*\n";
  for (std::string line : lines) {
    for (std::size_t at = line.find("*/"); !cpp && at != std::string::npos; at = line.find("*/", at)) line.replace(at, 2, "* /");
    out += (cpp ? "// " : "") + line + "\n";
  }
  if (!cpp) out += "*/\n";
  return out;
}

/// The C declaration of `inner` as `type`: "char *name", "int name[4]", "char (*name)[4]".
std::string declarator(const decomp::HighType& type, const std::string& inner, std::set<CHelper>& helpers) {
  using K = decomp::HighType::Kind;
  switch (type.kind) {
    case K::Void: return "void " + inner;
    case K::Pointer: {
      std::string p = "*" + inner;
      if (type.target == nullptr) return "void " + p;
      if (type.target->kind == K::Array) p = "(" + p + ")";
      return declarator(*type.target, p, helpers);
    }
    case K::Array: {
      const std::string dims = inner + "[" + std::to_string(type.count) + "]";
      if (type.target == nullptr) return "unsigned char " + dims;
      return declarator(*type.target, dims, helpers);
    }
    case K::Base: break;
  }
  const std::string name = type.name.empty() ? "unkbyte" + std::to_string(std::max(type.size, 1)) : decomp::c_name(type.name);
  if (auto h = c_helper(name)) helpers.insert(*h);
  return name + " " + inner;
}

/// The function's prototype as its C writes it, up to the body's brace: DecompiledFunction's
/// signature.
std::string prototype_of(const std::vector<decomp::CLine>& lines) {
  std::size_t first = lines.size();
  for (std::size_t i = 0; i < lines.size() && first == lines.size(); ++i) {
    for (const CToken& t : lines[i].tokens) {
      if (t.kind == CToken::Kind::FunctionName) {
        first = i;
        break;
      }
    }
  }
  if (first == lines.size()) return {};
  std::vector<decomp::CLine> head;
  for (std::size_t i = first; i < lines.size(); ++i) {
    decomp::CLine line{lines[i].indent, {}};
    bool brace = false;
    for (const CToken& t : lines[i].tokens) {
      if (t.kind == CToken::Kind::Syntax && t.text == "{") {
        brace = true;
        break;
      }
      if (t.kind != CToken::Kind::Comment) line.tokens.push_back(t);
    }
    head.push_back(std::move(line));
    if (brace) break;
  }
  std::string text = decomp::c_text(head);
  while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())) != 0) text.pop_back();
  return text.empty() ? text : text + ";";
}

/// The helpers, made-up types and globals the C uses. A global is a variable of the global scope
/// in memory, or a constant that is one's address (`crc_table[i]`, `&DAT_00104010`): its
/// declaration here is the decompiler's type, which the program's data's replaces where it has
/// some.
void collect(const decomp::DecodedFunction& d, const program::AddressSpace* data_space, Piece& piece) {
  const decomp::HighTree* tree = d.tree ? &*d.tree : nullptr;
  std::set<std::string> named;
  // A calling convention's name: a word the prototype's line has as syntax before the function's.
  static const std::set<std::string_view> kKeywords = {"struct", "union", "enum", "const", "volatile", "unsigned", "signed", "static",
                                                       "extern", "inline", "register", "void", "auto", "restrict"};
  for (const decomp::CLine& line : d.lines) {
    const auto name = std::ranges::find(line.tokens, CToken::Kind::FunctionName, &CToken::kind);
    if (name == line.tokens.end()) continue;
    for (auto t = line.tokens.begin(); t != name; ++t) {
      if (t->kind != CToken::Kind::Syntax || t->text.empty() || kKeywords.contains(t->text)) continue;
      const bool word = std::ranges::all_of(t->text, [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_'; }) &&
                        std::isdigit(static_cast<unsigned char>(t->text.front())) == 0;
      if (word) piece.helpers.insert(CHelper{CHelper::Kind::Convention, t->text, 0, 0});
    }
    break;
  }
  for (const decomp::CLine& line : d.lines) {
    for (const CToken& t : line.tokens) {
      std::string_view text = t.text;
      switch (t.kind) {
        case CToken::Kind::Op: {
          std::array<int, 3> sizes{0, 0, 0};
          if (tree != nullptr && t.op >= 0) {
            if (const int i = tree->op(static_cast<std::uint32_t>(t.op)); i >= 0) {
              const decomp::HighOp& op = tree->ops[static_cast<std::size_t>(i)];
              for (std::size_t k = 0; k < 2 && k < op.inputs.size(); ++k) {
                if (op.inputs[k] >= 0) sizes[k] = tree->varnodes[static_cast<std::size_t>(op.inputs[k])].size;
              }
              if (op.output >= 0) sizes[2] = tree->varnodes[static_cast<std::size_t>(op.output)].size;
            }
          }
          // NAN is the test only as an op: a value NAN has no sizes.
          if (text == "NAN" && sizes[0] == 0) sizes[0] = 1;
          if (auto h = c_helper(text, sizes)) piece.helpers.insert(*h);
          break;
        }
        case CToken::Kind::Type:
          if (auto h = c_helper(decomp::c_name(text))) piece.helpers.insert(*h);
          break;
        case CToken::Kind::FunctionName:
          if (text == "halt_baddata") piece.helpers.insert(*c_helper(text));
          break;
        case CToken::Kind::Syntax:
        case CToken::Kind::Variable: {
          if (text.starts_with('-')) text.remove_prefix(1);
          if (text == "INFINITY" || text == "NAN") {
            piece.helpers.insert(*c_helper(text));
            break;
          }
          // A global's name is in the global color (ClangToken.GLOBAL_COLOR).
          if (t.kind != CToken::Kind::Variable || t.color != decomp::syntax::kGlobal) break;
          const std::string name = decomp::c_name(t.text);
          if (!named.insert(name).second) break;
          std::optional<Address> at;
          std::string declaration;
          if (tree != nullptr && t.varnode >= 0) {
            const int vi = tree->varnode(t.varnode);
            const decomp::HighVarnode* vn = vi >= 0 ? &tree->varnodes[static_cast<std::size_t>(vi)] : nullptr;
            const decomp::HighVariable* hv = vn != nullptr && vn->high >= 0 ? &tree->variables[static_cast<std::size_t>(vn->high)] : nullptr;
            if (hv != nullptr) {
              // Where the variable is in memory: the token's varnode may be a register it was read into.
              for (const int k : hv->instances) {
                const decomp::HighVarnode& v = tree->varnodes[static_cast<std::size_t>(k)];
                if (v.space != nullptr && v.space->is_memory()) {
                  at = Address{v.space, v.offset - static_cast<std::uint64_t>(std::max(hv->offset, 0))};
                  break;
                }
              }
              if (hv->kind == decomp::HighVariable::Kind::Global && hv->offset < 0 && hv->type != nullptr) declaration = declarator(*hv->type, name, piece.helpers);
            }
            // A constant that is its address (&DAT_00104010).
            if (!at && vn != nullptr && vn->space != nullptr && vn->space->type == program::SpaceType::Constant && data_space != nullptr) at = Address{data_space, vn->offset};
          } else if (tree != nullptr && t.op >= 0) {
            // Its address as PTRSUB's offset from the space's base (registry[i].id).
            constexpr int kPtrsub = 66;
            if (const int i = tree->op(static_cast<std::uint32_t>(t.op)); i >= 0) {
              const decomp::HighOp& op = tree->ops[static_cast<std::size_t>(i)];
              if (op.code == kPtrsub && op.inputs.size() >= 2 && op.inputs[1] >= 0 && data_space != nullptr) {
                const decomp::HighVarnode& v = tree->varnodes[static_cast<std::size_t>(op.inputs[1])];
                if (v.space != nullptr && v.space->type == program::SpaceType::Constant) at = Address{data_space, v.offset};
              }
            }
          }
          if (declaration.empty()) {
            // What it is isn't said here: a byte, unless the program's data says more.
            declaration = "undefined " + name;
            if (auto h = c_helper("undefined")) piece.helpers.insert(*h);
          }
          piece.globals.push_back({at, name, declaration});
          break;
        }
        default: break;
      }
    }
  }
}

/// A function's piece from what its decompile gave.
Piece make_piece(const Context& c, const std::string& name, const std::string& signature, Result<decomp::Decompiled> out) {
  Piece p;
  std::string why;
  if (!out) {
    why = out.error().message;
  } else if (out->status == decomp::Decompiled::Status::Timeout) {
    why = "the decompiler took longer than it's allowed (decompiler.timeout)";
  } else if (out->status != decomp::Decompiled::Status::Ok) {
    why = out->error.empty() ? std::string("the decompiler gave no C") : out->error;
  } else if (auto decoded = decomp::decode_function(*c.ids, *c.spaces, out->output); !decoded) {
    why = decoded.error().message;
  } else if (decoded->lines.empty()) {
    why = out->error.empty() ? std::string("the decompiler gave no C") : out->error;
  } else {
    p.body = decomp::c_text(decoded->lines);
    p.prototype = prototype_of(decoded->lines);
    if (p.prototype.empty()) p.prototype = signature + ";";
    collect(*decoded, c.data_space, p);
    return p;
  }
  while (!why.empty() && std::isspace(static_cast<unsigned char>(why.back())) != 0) why.pop_back();
  p.failed = true;
  p.prototype = signature + ";";
  p.body = comment_block(c.cpp, {"Unable to decompile '" + name + "'", "Cause: " + why});
  return p;
}

/// Equate.getDisplayValue.
std::string display_value(std::int64_t v) {
  const std::uint64_t magnitude = v < 0 ? 0 - static_cast<std::uint64_t>(v) : static_cast<std::uint64_t>(v);
  char buf[32];
  std::snprintf(buf, sizeof buf, "%s0x%llx", v < 0 ? "-" : "", static_cast<unsigned long long>(magnitude));
  return buf;
}

/// The names a header's typedefs and #defines give, so they aren't defined again.
std::set<std::string, std::less<>> defined_names(std::string_view text) {
  std::set<std::string, std::less<>> out;
  const auto ident = [](char ch) { return std::isalnum(static_cast<unsigned char>(ch)) != 0 || ch == '_'; };
  for (std::size_t at = text.find("typedef"); at != std::string_view::npos; at = text.find("typedef", at + 1)) {
    if (at > 0 && ident(text[at - 1])) continue;
    const std::size_t end = text.find(';', at);
    if (end == std::string_view::npos) break;
    std::string_view statement = text.substr(at, end - at);
    std::size_t name_end = statement.size();
    if (const std::size_t fn = statement.find("(*"); fn != std::string_view::npos) {
      name_end = statement.find(')', fn);
      statement = statement.substr(0, name_end == std::string_view::npos ? statement.size() : name_end);
      name_end = statement.size();
    } else {
      while (name_end > 0 && statement[name_end - 1] == ']') name_end = statement.rfind('[', name_end - 1);
    }
    while (name_end > 0 && std::isspace(static_cast<unsigned char>(statement[name_end - 1])) != 0) --name_end;
    std::size_t start = name_end;
    while (start > 0 && ident(statement[start - 1])) --start;
    if (start < name_end) out.emplace(statement.substr(start, name_end - start));
  }
  for (std::size_t at = text.find("#define"); at != std::string_view::npos; at = text.find("#define", at + 1)) {
    std::size_t s = at + 7;
    while (s < text.size() && (text[s] == ' ' || text[s] == '\t')) ++s;
    std::size_t e = s;
    while (e < text.size() && ident(text[e])) ++e;
    if (e > s) out.emplace(text.substr(s, e - s));
  }
  return out;
}

std::string guard_of(const std::filesystem::path& header) {
  std::string g = header.filename().string();
  for (char& ch : g) ch = std::isalnum(static_cast<unsigned char>(ch)) != 0 ? static_cast<char>(std::toupper(static_cast<unsigned char>(ch))) : '_';
  if (g.empty() || std::isdigit(static_cast<unsigned char>(g.front())) != 0 || g.front() == '_') g = "H_" + g;
  return g;
}

/// A function Function ID or a thunk says is library code.
bool library_function(const listing::ListingModel& model, const program::Function& f) {
  if (f.thunked) return true;
  for (const listing::ListingModel::Mark& m : model.marks(f.entry, f.entry)) {
    if (m.category == "Function ID Analyzer") return true;
  }
  constexpr int kPlate = 3;
  const std::optional<std::string> plate = model.comment_at(f.entry, kPlate);
  return plate && plate->starts_with("Library Function");
}

/// Removes a file when it goes out of scope.
struct Scratch {
  std::filesystem::path path;
  ~Scratch() {
    std::error_code ec;
    std::filesystem::remove(path, ec);
  }
};

}  // namespace

Result<Report> c_export(const Source& s, const Request& r) {
  if (s.model == nullptr) return fail(Errc::InvalidArgument, "C export reads the listing: there's none here");
  if (!s.decompiler) return fail(Errc::Unsupported, "C export needs the decompiler, which isn't at hand here");
  if (r.out.extension() == ".h") return fail(Errc::InvalidArgument, "Name the C file, ending .c: its header is written beside it as .h");
  const Options o{r.options};
  const bool with_header = o.flag("header", true);
  const bool with_types = o.flag("types", true);
  const bool with_globals = o.flag("globals", true);
  const bool with_helpers = o.flag("helpers", true);
  const bool with_addresses = o.flag("addresses", true);
  const bool compilable = o.flag("compilable", false);
  const bool skip_library = o.flag("skip_library", false);
  const bool exclude_tags = o.flag("exclude_tags", true);
  const std::string style = o.text("comment_style", "decompiler");
  if (style != "decompiler" && style != "c" && style != "cplusplus") return fail(Errc::InvalidArgument, "comment_style is decompiler, c or cplusplus, not " + style);
  const listing::ListingModel& model = *s.model;
  const program::Program& program = *s.program;
  std::filesystem::path header_path = r.out;
  header_path.replace_extension(".h");
  Report report;

  auto opened = s.decompiler();
  if (!opened) return std::unexpected(opened.error());
  decomp::DecompilerPool& pool = **opened;
  // The comment style: the decompiler's own unless the export says.
  const auto style_of = [](const std::vector<decomp::DecompileOption>& options) {
    for (const decomp::DecompileOption& d : options) {
      if (d.element == "commentstyle") return d.p1;
    }
    return std::string("c");
  };
  // As the functions are decompiled: the first's own setup, which a script's run gives each, else
  // the pool's.
  bool cpp = style == "cplusplus";
  const bool override_style = style != "decompiler";
  const auto setup_for = [&](const program::Function& f) -> std::shared_ptr<const decomp::DecompileSetup> {
    std::shared_ptr<const decomp::DecompileSetup> own = s.decompile_setup ? s.decompile_setup(f) : nullptr;
    if (own == nullptr && !override_style && pool.options().syntax_tree) return nullptr;  // the pool's: its cache serves
    decomp::DecompileSetup made;
    if (own != nullptr) {
      made = *own;
    } else {
      made.options = pool.options().options;
    }
    made.syntax_tree = true;  // what says the helpers' sizes and which variables are global
    if (override_style) {
      std::erase_if(made.options, [](const decomp::DecompileOption& d) { return d.element == "commentstyle"; });
      if (cpp) made.options.push_back({"commentstyle", "cplusplus", {}, {}});
    }
    return std::make_shared<const decomp::DecompileSetup>(std::move(made));
  };

  // The functions: by entry, in the selection if there's one, less what the filters leave out.
  std::set<std::string> tag_names;
  if (const std::string tags = o.text("tags", ""); !tags.empty()) {
    auto known = program.function_tags();
    if (!known) return std::unexpected(known.error());
    for (std::size_t start = 0; start <= tags.size();) {
      std::size_t comma = tags.find(',', start);
      if (comma == std::string::npos) comma = tags.size();
      std::string name = tags.substr(start, comma - start);
      name.erase(0, name.find_first_not_of(" \t"));
      name.erase(name.find_last_not_of(" \t") + 1);
      // Ghidra's: a tag the program hasn't is no filter.
      if (std::ranges::any_of(*known, [&](const program::FunctionTag& t) { return t.name == name; })) tag_names.insert(name);
      start = comma + 1;
    }
  }
  std::vector<const program::Function*> functions;
  for (const auto& [entry, f] : model.functions().entries()) {
    if (r.within && !r.within->contains(entry)) continue;
    if (!tag_names.empty()) {
      const bool tagged = std::ranges::any_of(f->tags, [&](const std::string& t) { return tag_names.contains(t); });
      if (tagged == exclude_tags) continue;
    }
    if (skip_library && library_function(model, *f)) continue;
    functions.push_back(f);
  }
  if (!override_style) {
    std::shared_ptr<const decomp::DecompileSetup> first = s.decompile_setup && !functions.empty() ? s.decompile_setup(*functions.front()) : nullptr;
    cpp = style_of(first != nullptr ? first->options : pool.options().options) == "cplusplus";
  }
  std::vector<std::string> names, signatures;
  std::vector<bool> code;
  for (const program::Function* f : functions) {
    names.push_back(f->symbol != nullptr ? model.symbols().name(*f->symbol) : program::ghidra_address_string(f->entry));
    signatures.push_back(model.signature(*f));
    code.push_back(model.is_instruction(f->entry));
  }

  // Decompiled at Batch priority, a window of them at a time, written in order as they come.
  const decomp::Ids ids(program.profile());
  const Context context{&ids, &program.addresses(), cpp, program.addresses().default_space()};
  struct State {
    std::mutex m;
    std::condition_variable cv;
    std::map<std::size_t, Piece> ready;
    int outstanding = 0;
  };
  auto state = std::make_shared<State>();
  std::vector<std::uint64_t> tickets(functions.size(), 0);
  const std::size_t window = static_cast<std::size_t>(std::max(4, pool.processes() * 4));
  const auto submit = [&](std::size_t i) {
    const program::Function& f = *functions[i];
    if (!code[i]) {
      // No instruction at its entry: a prototype alone, as Ghidra writes.
      Piece p;
      p.prototype = signatures[i] + ";";
      p.prototype_only = true;
      const std::scoped_lock lock(state->m);
      state->ready.emplace(i, std::move(p));
      return;
    }
    {
      const std::scoped_lock lock(state->m);
      ++state->outstanding;
    }
    tickets[i] = pool.submit(
        f, decomp::DecompilerPool::Priority::Batch,
        [state, i, &context, name = names[i], signature = signatures[i]](const program::Function&, Result<decomp::Decompiled> out) {
          Piece p = make_piece(context, name, signature, std::move(out));
          const std::scoped_lock lock(state->m);
          state->ready.emplace(i, std::move(p));
          --state->outstanding;
          state->cv.notify_all();
        },
        setup_for(f));
  };
  // What's queued is taken back, and its Done waited for: it refers to what's here.
  const auto stop = [&](std::size_t from, std::size_t to) {
    for (std::size_t i = from; i < to; ++i) {
      if (tickets[i] != 0) pool.cancel(tickets[i]);
    }
    std::unique_lock lock(state->m);
    state->cv.wait(lock, [&] { return state->outstanding == 0; });
  };

  const std::filesystem::path bodies_path = r.out.string() + ".bodies.part";
  const Scratch scratch{bodies_path};
  std::ofstream bodies(bodies_path, std::ios::binary | std::ios::trunc);
  if (!bodies) return fail(Errc::Io, "Can't write " + bodies_path.string());
  std::vector<std::pair<std::string, std::size_t>> prototypes;  // and whose
  std::set<std::string> decompiled_names;
  std::map<Address, Global> globals;
  std::vector<Global> unplaced;  // whose address no decompile said nor name finds
  std::set<std::string> global_names;
  std::set<CHelper> helpers;
  int failed = 0;
  std::size_t next_submit = 0;
  const std::size_t total = std::max<std::size_t>(functions.size(), 1);
  for (std::size_t next = 0; next < functions.size();) {
    while (next_submit < functions.size() && next_submit < next + window) submit(next_submit++);
    Piece piece;
    {
      std::unique_lock lock(state->m);
      if (!state->cv.wait_for(lock, std::chrono::milliseconds(100), [&] { return state->ready.contains(next); })) {
        lock.unlock();
        if (auto c = canceled_if(r, static_cast<double>(next) / static_cast<double>(total)); !c) {
          stop(next, next_submit);
          return std::unexpected(c.error());
        }
        continue;
      }
      piece = std::move(state->ready.extract(next).mapped());
    }
    const program::Function& f = *functions[next];
    if (!piece.prototype.empty()) prototypes.emplace_back(std::move(piece.prototype), next);
    if (!piece.prototype_only) decompiled_names.insert(names[next]);
    if (!piece.body.empty()) {
      if (with_addresses) bodies << comment_line(cpp, names[next] + " at " + program::ghidra_address_string(f.entry)) << '\n';
      bodies << piece.body << '\n';
    }
    if (piece.failed) ++failed;
    for (Global& g : piece.globals) {
      if (!global_names.insert(g.name).second) continue;
      if (!g.at) g.at = model.find(g.name);
      if (g.at && model.function_at(*g.at) != nullptr) continue;  // a function as a pointer: it has its prototype
      if (g.at) {
        globals.emplace(*g.at, std::move(g));
      } else {
        unplaced.push_back(std::move(g));
      }
    }
    helpers.insert(piece.helpers.begin(), piece.helpers.end());
    ++next;
    if (auto c = canceled_if(r, static_cast<double>(next) / static_cast<double>(total)); !c) {
      stop(next, next_submit);
      return std::unexpected(c.error());
    }
  }
  bodies.close();
  if (!bodies) return fail(Errc::Io, "Can't write " + bodies_path.string());
  if (failed > 0) {
    report.notes.push_back(std::to_string(failed) + " of " + std::to_string(functions.size()) +
                           " functions couldn't be decompiled: the C says why where each would be");
  }

  // The types, through Export C Header's writer, and the equates.
  std::string equates_text, types_text;
  if (with_types) {
    auto equates = program.equates();
    if (!equates) return std::unexpected(equates.error());
    std::ranges::sort(*equates, {}, &program::Equate::name);
    std::set<std::string> seen;
    for (const program::Equate& e : *equates) {
      if (e.name.starts_with("dtID:")) continue;  // an enum's member: the enum defines it
      const std::string name = decomp::c_name(e.name);
      if (!seen.insert(name).second) continue;
      equates_text += "#define " + name + " " + display_value(e.value) + "\n";
    }
    if (!s.editor) {
      report.notes.push_back("The types were left out: there's no editor of the program here to write them");
    } else if (auto editor = s.editor(); !editor) {
      report.notes.push_back("The types were left out: " + editor.error().message);
    } else {
      edit::Editor& e = **editor;
      edit::CHeaderOptions options;
      options.compilable = compilable;
      options.guard = header_path.stem().string() + "_types.h";
      std::map<std::int64_t, edit::DataTypePtr> made;
      auto written = edit::write_c_header(e, [&]() -> Result<std::vector<edit::DataTypePtr>> {
        std::vector<edit::DataTypePtr> out;
        for (const std::int64_t id : edit::tree_order(e.types())) {
          auto t = edit::archive_type(e.types(), id, made);
          if (!t) return std::unexpected(t.error());
          out.push_back(*t);
        }
        return out;
      }, options);
      edit::release_archive_types(made);
      if (!written) return std::unexpected(written.error());
      types_text = std::move(*written);
      if (compilable) report.notes.push_back("The compilable header renames some types; the C keeps the program's names");
    }
  }
  std::string helpers_text;
  if (with_helpers) helpers_text = c_helper_definitions(helpers, defined_names(equates_text + types_text), cpp);
  std::string declarations;
  if (with_globals) {
    // The program's data, where a global has some, says its type as the types header names it.
    if (with_types && !compilable && s.editor) {
      if (auto editor = s.editor(); editor) {
        edit::Editor& e = **editor;
        std::vector<edit::CVariable> variables;
        std::vector<Global*> which;
        std::map<std::int64_t, edit::DataTypePtr> made;
        for (auto& [at, g] : globals) {
          const std::optional<listing::ListingModel::DataUnit> unit = model.data_unit(at, {});
          if (!unit || unit->type == 0 || unit->address != at) continue;
          auto type = edit::archive_type(e.types(), unit->type, made);
          if (!type) continue;
          variables.push_back({g.name, *type, unit->length});
          which.push_back(&g);
        }
        auto declared = edit::c_declarations(e, variables);
        edit::release_archive_types(made);
        if (!declared) return std::unexpected(declared.error());
        for (std::size_t k = 0; k < which.size(); ++k) which[k]->declaration = std::move((*declared)[k]);
      }
    }
    for (const auto& [at, g] : globals) {
      declarations += g.declaration + ";";
      if (with_addresses) declarations += " " + comment_line(cpp, program::ghidra_address_string(at));
      declarations += "\n";
    }
    std::ranges::sort(unplaced, {}, &Global::name);
    for (const Global& g : unplaced) declarations += g.declaration + ";\n";
  }
  // An external function a thunk stands for has the thunk's name: the thunk's prototype is the
  // one C sees, not both.
  std::string prototypes_text;
  for (const auto& [p, i] : prototypes) {
    if (!code[i] && decompiled_names.contains(names[i])) continue;
    prototypes_text += p + "\n";
  }

  // What heads the header, or the C file when there's no header.
  const auto head = [&](AtomicOut& out) {
    if (!equates_text.empty()) out.line(equates_text);
    if (!types_text.empty()) out.line(types_text);
    if (!helpers_text.empty()) out.line(helpers_text);
    if (!prototypes_text.empty()) out.line(prototypes_text);
  };
  const std::string version(geryon_version());
  const std::string program_name = program.name();
  if (with_header) {
    AtomicOut h(header_path);
    if (!h.ok()) return fail(Errc::Io, "Can't write " + header_path.string());
    const std::string guard = guard_of(header_path);
    h.line(comment_line(cpp, header_path.filename().string() + ": the types, equates and prototypes of " + program_name + ", decompiled by Geryon " + version));
    h.line("#ifndef " + guard);
    h.line("#define " + guard);
    h.line();
    head(h);
    h.line("#endif");
    auto done = h.commit();
    if (!done) return std::unexpected(done.error());
    report.bytes += *done;
  }
  AtomicOut c(r.out);
  if (!c.ok()) return fail(Errc::Io, "Can't write " + r.out.string());
  c.line(comment_line(cpp, r.out.filename().string() + ": " + program_name + ", decompiled by Geryon " + version));
  if (with_header) {
    c.line("#include \"" + header_path.filename().string() + "\"");
    c.line();
  } else {
    c.line();
    head(c);
  }
  if (!declarations.empty()) c.line(declarations);
  std::ifstream in(bodies_path, std::ios::binary);
  std::vector<char> chunk(1 << 16);
  while (in) {
    in.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
    const auto n = static_cast<std::size_t>(in.gcount());
    if (n == 0) break;
    c.write(std::as_bytes(std::span(chunk.data(), n)));
  }
  auto done = c.commit();
  if (!done) return std::unexpected(done.error());
  report.bytes += *done;
  return report;
}

}  // namespace geryon::exporting::detail
