#include "preprocessor.hh"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <fstream>
#include <iterator>
#include <system_error>
#include <utility>

#include "../monitor_tick.hh"

namespace geryon::cparse::c17 {

std::string Diagnostic::text() const {
  std::string out;
  for (std::size_t i = 0; i < included_from.size(); ++i) {
    out += (i == 0 ? "In file included from " : "                 from ") + included_from[i].first + ":" + std::to_string(included_from[i].second) +
           (i + 1 == included_from.size() ? ":\n" : ",\n");
  }
  const char* kind = level == Level::Error ? "error" : level == Level::Warning ? "warning" : "note";
  out += file + ":" + std::to_string(line) + ":" + std::to_string(column) + ": " + kind + ": " + message + "\n";
  return out;
}

namespace {

constexpr int kMaxIncludeDepth = 200;

/// The GNU attributes __has_attribute says are there (GCC's value is the version it came in;
/// any nonzero does).
constexpr std::string_view kAttributes[] = {
    "aligned", "alloc_size", "always_inline", "cdecl", "cleanup", "cold", "const", "constructor", "deprecated", "destructor",
    "error", "externally_visible", "fallthrough", "fastcall", "format", "format_arg", "gnu_inline", "hot", "malloc", "mode",
    "ms_abi", "ms_struct", "gcc_struct", "naked", "noinline", "nonnull", "noreturn", "nothrow", "packed", "pure", "regparm",
    "returns_nonnull", "returns_twice", "section", "sentinel", "stdcall", "sysv_abi", "thiscall", "transparent_union",
    "unavailable", "unused", "used", "vector_size", "visibility", "warn_unused_result", "warning", "weak", "may_alias",
    "access", "nonstring", "no_instrument_function", "artificial", "leaf", "copy", "alias", "tls_model", "designated_init",
    "flatten", "noipa", "no_sanitize", "no_stack_protector", "nocf_check", "fd_arg", "null_terminated_string_arg",
    "counted_by", "assume_aligned", "warn_if_not_aligned", "objc_root_class", "availability", "swift_name", "enum_extensibility",
    "flag_enum", "ns_returns_retained", "cf_returns_retained", "overloadable", "diagnose_if", "enable_if", "nodiscard",
    "maybe_unused", "vectorcall", "regcall", "preserve_most", "preserve_all", "target", "optimize"};

std::string escape_string(std::string_view s) {
  std::string out;
  for (const char c : s) {
    if (c == '"' || c == '\\') out += '\\';
    out += c;
  }
  return out;
}

/// _Pragma's string, its escapes undone (destringization).
std::string destringize(std::string_view literal) {
  std::size_t open = literal.find('"');
  if (open == std::string_view::npos) return {};
  std::string_view body = literal.substr(open + 1);
  if (body.ends_with('"')) body.remove_suffix(1);
  std::string out;
  for (std::size_t i = 0; i < body.size(); ++i) {
    if (body[i] == '\\' && i + 1 < body.size() && (body[i + 1] == '"' || body[i + 1] == '\\')) ++i;
    out += body[i];
  }
  return out;
}

std::string spell(const std::vector<Token>& tokens) {
  std::string out;
  for (std::size_t i = 0; i < tokens.size(); ++i) {
    if (i != 0 && tokens[i].space) out += ' ';
    out += tokens[i].text;
  }
  return out;
}

/// Whether two tokens written next to each other would read as one: what needs a space between.
bool would_join(const Token& a, const Token& b) {
  const auto word = [](const Token& t) { return t.kind == Tok::Ident || t.kind == Tok::Number || t.kind == Tok::Char || t.kind == Tok::String; };
  if (word(a) && word(b)) return true;
  if (a.kind == Tok::Number && (b.text == "." || b.text == "+" || b.text == "-")) return true;
  if (a.kind == Tok::Punct && b.kind == Tok::Punct) {
    const std::string both = a.text + b.text;
    for (const std::string_view p : {"++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "->", "##", "+=", "-=", "*=", "/=", "%=", "&=",
                                     "|=", "^=", "...", "..", "//", "/*", "<:", ":>", "<%", "%>", "%:"}) {
      if (both.starts_with(p)) return true;
    }
  }
  return a.kind == Tok::Punct && a.text == "." && b.kind == Tok::Number;
}

/// An integer in #if, unsigned or not (C17 6.10.1: intmax_t and uintmax_t).
struct Value {
  std::uint64_t v = 0;
  bool unsign = false;
  [[nodiscard]] std::int64_t s() const { return static_cast<std::int64_t>(v); }
  [[nodiscard]] bool truth() const { return v != 0; }
};

/// What can't be evaluated, said as it's said.
struct EvalError {
  std::string message;
  Token at;
};

}  // namespace

struct Preprocessor::Impl {
  Preprocessor& self;
  PreprocessorOptions opt;

  /// An open file: its tokens, where its presumed lines and name are now, and where it came from.
  struct Source {
    int file = 0;                 ///< its real file's index (files_)
    int presumed = 0;             ///< #line's name for it, an index into files_
    int line_delta = 0;           ///< presumed line less physical line
    std::filesystem::path path;   ///< the real file
    int found_at = -1;            ///< the include path it was found through, for #include_next
    std::vector<Token> tokens;
    std::size_t at = 0;
    std::size_t cond_depth = 0;   ///< the conditional stack's depth as it opened
    int included_line = 0;        ///< where its includer included it (presumed)
  };
  struct Cond {
    bool taken = false;  ///< a group of it has been included
    bool in_else = false;
    Token where;
  };

  std::vector<Source> stack;
  std::deque<std::string> queued;
  std::deque<Token> pending;
  std::vector<Cond> conds;
  std::unordered_map<std::string, Macro> macros;
  std::unordered_map<std::string, std::uint64_t> defined_at;  ///< definition order, for object_macros
  std::uint64_t defines = 0;
  std::map<std::string, std::vector<std::optional<Macro>>> pushed;
  std::set<std::filesystem::path> once;
  std::map<std::filesystem::path, std::string> guards;  ///< a whole-file include guard, by file
  std::map<std::pair<std::string, std::string>, std::pair<std::filesystem::path, int>> found;  ///< (from, name) -> path, index
  std::unordered_map<std::string, int> file_index;
  int counter = 0;
  bool stopped = false;
  MonitorTick tick{256};
  // The output text's place.
  int out_file = -1;
  int out_line = 0;
  bool out_bol = true;
  Token out_last;

  Impl(Preprocessor& p, PreprocessorOptions o) : self(p), opt(std::move(o)) { tick.set(opt.monitor); }

  // --- Files and diagnostics ---------------------------------------------------------------

  int intern(const std::string& name) {
    const auto [it, made] = file_index.emplace(name, static_cast<int>(self.files_.size()));
    if (made) self.files_.push_back(name);
    return it->second;
  }

  void report(Diagnostic::Level level, const Token& at, std::string message) {
    Diagnostic d;
    d.level = level;
    // A macro argument's token is where it was written.
    const int file = at.spell_line > 0 ? at.spell_file : at.file;
    d.file = file >= 0 && file < static_cast<int>(self.files_.size()) ? self.files_[static_cast<std::size_t>(file)] : "<command line>";
    d.line = at.spell_line > 0 ? at.spell_line : at.line;
    d.column = at.spell_line > 0 ? at.spell_column : at.column;
    d.message = std::move(message);
    for (std::size_t i = stack.size(); i-- > 1;) {
      const Source& parent = stack[i - 1];
      d.included_from.emplace_back(self.files_[static_cast<std::size_t>(parent.presumed)], stack[i].included_line);
    }
    if (level == Diagnostic::Level::Error) {
      ++self.errors_;
      if (opt.error_limit > 0 && self.errors_ >= opt.error_limit && !stopped) {
        stopped = true;
        self.diagnostics_.push_back(std::move(d));
        Diagnostic fatal;
        fatal.level = Diagnostic::Level::Note;
        fatal.file = self.diagnostics_.back().file;
        fatal.line = self.diagnostics_.back().line;
        fatal.message = "too many errors (" + std::to_string(opt.error_limit) + "): the parse stops here";
        self.diagnostics_.push_back(std::move(fatal));
        return;
      }
    }
    self.diagnostics_.push_back(std::move(d));
  }
  void error(const Token& at, std::string message) { report(Diagnostic::Level::Error, at, std::move(message)); }
  void warn(const Token& at, std::string message) { report(Diagnostic::Level::Warning, at, std::move(message)); }

  [[nodiscard]] std::filesystem::path absolute(const std::filesystem::path& p) const {
    const std::filesystem::path full = p.is_absolute() ? p : opt.working_dir / p;
    return full.lexically_normal();
  }

  bool open(const std::filesystem::path& path, int found_at, int included_line, const Token* from) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
      if (from != nullptr) error(*from, path.string() + ": can't be read");
      return false;
    }
    const std::string text{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    // GERYON_PP_TRACE: each file as it's opened, as GCC's and clang's -H write them.
    static const bool trace = std::getenv("GERYON_PP_TRACE") != nullptr;
    if (trace) std::fprintf(stderr, "%s %s\n", std::string(stack.size() + (queued.empty() && stack.empty() ? 1 : 1), '.').c_str(), path.c_str());
    Source s;
    s.path = path;
    s.file = intern(path.string());
    s.presumed = s.file;
    s.found_at = found_at;
    s.included_line = included_line;
    s.cond_depth = conds.size();
    Lexed lexed = lex(text, s.file);
    s.tokens = std::move(lexed.tokens);
    stack.push_back(std::move(s));
    for (const auto& [line, problem] : lexed.problems) {
      Token at;
      at.file = stack.back().file;
      at.line = line;
      error(at, problem);
    }
    // A whole-file guard (#ifndef G … #endif, nothing outside): the file needn't be read again
    // while G is defined.
    const std::vector<Token>& t = stack.back().tokens;
    if (t.size() > 5 && t[0].is("#") && t[1].text == "ifndef" && t[2].kind == Tok::Ident && t[3].bol) {
      int depth = 0;
      std::size_t end = 0;
      bool other_group = false;  // an #else or #elif of it: then it's no guard
      for (std::size_t i = 0; i + 1 < t.size(); ++i) {
        if (!t[i].is("#") || !t[i].bol) continue;
        const std::string& d = t[i + 1].text;
        if (d == "if" || d == "ifdef" || d == "ifndef") ++depth;
        if (depth == 1 && (d == "else" || d == "elif" || d == "elifdef" || d == "elifndef")) other_group = true;
        if (d == "endif" && --depth == 0) {
          end = i;
          break;
        }
      }
      if (other_group) end = 0;
      if (end != 0) {
        std::size_t after = end + 2;
        while (after < t.size() && !t[after].bol) ++after;
        if (after < t.size() && t[after].kind == Tok::Eof) guards[path] = t[2].text;
      }
    }
    return true;
  }

  /// Directories' names by their lower case, for case-insensitive lookups.
  std::map<std::filesystem::path, std::map<std::string, std::string>> listings;

  /// A file there: as named, or (where the options say) its components matched case-insensitively.
  std::optional<std::filesystem::path> regular(const std::filesystem::path& p) {
    std::error_code ec;
    if (std::filesystem::is_regular_file(p, ec)) return p;
    if (!opt.case_insensitive_includes) return std::nullopt;
    std::string text = p.string();
    std::ranges::replace(text, '\\', '/');
    const std::filesystem::path q(text);
    if (std::filesystem::is_regular_file(q, ec)) return q;
    const auto lower = [](std::string s) {
      for (char& c : s) c = static_cast<char>(c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c);
      return s;
    };
    std::filesystem::path at = q.root_path();
    for (const auto& part : q.relative_path()) {
      const std::filesystem::path exact = at / part;
      if (part == "." || part == ".." || std::filesystem::exists(exact, ec)) {
        at = exact;
        continue;
      }
      auto [it, made] = listings.try_emplace(at);
      if (made) {
        for (const auto& entry : std::filesystem::directory_iterator(at.empty() ? std::filesystem::path(".") : at, ec)) {
          const std::string name = entry.path().filename().string();
          it->second.emplace(lower(name), name);
        }
      }
      const auto found = it->second.find(lower(part.string()));
      if (found == it->second.end()) return std::nullopt;
      at /= found->second;
    }
    if (std::filesystem::is_regular_file(at, ec)) return at;
    return std::nullopt;
  }

  /// The next file queued, opened; false when there's none.
  bool next_queued() {
    while (!queued.empty()) {
      const std::string name = queued.front();
      queued.pop_front();
      std::filesystem::path p(name);
      std::filesystem::path full;
      std::error_code ec;
      (void)ec;
      if (const auto found = regular(absolute(p))) {
        full = *found;
      } else {
        for (std::size_t i = 0; i < opt.include_paths.size() && full.empty(); ++i) {
          if (const auto candidate = regular(absolute(std::filesystem::path(opt.include_paths[i]) / p))) full = *candidate;
        }
      }
      Token at;
      at.file = intern(name);
      at.line = 1;
      if (full.empty()) {
        error(at, name + ": no such file");
        continue;
      }
      // As any #include: a file already read whole once, or whose guard is defined, isn't again.
      full = full.lexically_normal();
      if (once.contains(full)) continue;
      if (const auto g = guards.find(full); g != guards.end() && macros.contains(g->second)) continue;
      if (open(full, -1, 0, &at)) return true;
    }
    return false;
  }

  // --- Reading tokens ---------------------------------------------------------------------

  /// The next token as it stands, no macro expanded: what's been put back first, then the open
  /// files'. Eof when every file is done.
  Token read() {
    if (!pending.empty()) {
      Token t = std::move(pending.front());
      pending.pop_front();
      return t;
    }
    for (;;) {
      if (stack.empty() && !next_queued()) {
        Token eof;
        eof.kind = Tok::Eof;
        eof.bol = true;
        return eof;
      }
      Source& s = stack.back();
      Token t = s.tokens[s.at];
      if (t.kind == Tok::Eof) {
        end_of_file();
        continue;
      }
      ++s.at;
      t.line += s.line_delta;
      t.file = s.presumed;
      return t;
    }
  }

  /// The next token's place in the file being read, without taking it (none from what's put back).
  [[nodiscard]] const Token* peek_file() const {
    if (!pending.empty()) return &pending.front();
    if (stack.empty()) return nullptr;
    const Source& s = stack.back();
    return &s.tokens[s.at];
  }

  void end_of_file() {
    Source& s = stack.back();
    if (conds.size() > s.cond_depth) {
      Token at = s.tokens.back();
      at.file = s.presumed;
      error(conds.back().where, "unterminated conditional directive");
      conds.resize(s.cond_depth);
    }
    stack.pop_back();
  }

  /// The rest of a directive's line.
  std::vector<Token> rest_of_line() {
    std::vector<Token> out;
    for (;;) {
      const Token* t = peek_file();
      if (t == nullptr || t->kind == Tok::Eof || (t->bol && !t->from_macro)) break;
      out.push_back(read());
    }
    return out;
  }

  // --- Macros -----------------------------------------------------------------------------

  /// What reads a macro's arguments: the main stream (what's put back, then the files), or a list.
  struct Input {
    Impl& pp;
    std::deque<Token>* list = nullptr;  ///< reading a list alone (an argument's own expansion)
    [[nodiscard]] const Token* peek() const {
      if (list != nullptr) return list->empty() ? nullptr : &list->front();
      const Token* t = pp.peek_file();
      return t != nullptr && t->kind == Tok::Eof && pp.pending.empty() && pp.stack.size() <= 1 && pp.queued.empty() ? nullptr : t;
    }
    Token get() {
      if (list != nullptr) {
        Token t = std::move(list->front());
        list->pop_front();
        return t;
      }
      return pp.read();
    }
    void unget(Token t) {
      if (list != nullptr) {
        list->push_front(std::move(t));
      } else {
        pp.pending.push_front(std::move(t));
      }
    }
  };

  /// A function-like macro's arguments, after its '(': each as given, and the ')' that ends them.
  /// None where they don't end (a list runs out): the name isn't an invocation then.
  std::optional<std::pair<std::vector<std::vector<Token>>, Token>> arguments(Input& in, const Macro& m, const Token& name) {
    std::vector<std::vector<Token>> args(1);
    std::vector<Token> taken;
    int depth = 0;
    for (;;) {
      if (in.list == nullptr) {
        // A directive among the arguments is carried out, as GCC does.
        const Token* p = in.peek();
        if (p != nullptr && p->is("#") && p->bol && !p->from_macro) {
          Token hash = in.get();
          directive(hash);
          continue;
        }
      }
      const Token* p = in.peek();
      if (p == nullptr || p->kind == Tok::Eof) {
        if (in.list == nullptr) error(name, "unterminated argument list invoking macro \"" + m.name + "\"");
        for (auto it = taken.rbegin(); it != taken.rend(); ++it) in.unget(std::move(*it));
        return std::nullopt;
      }
      Token t = in.get();
      taken.push_back(t);
      if (t.is("(")) {
        ++depth;
      } else if (t.is(")")) {
        if (depth == 0) {
          // "f()" is one empty argument: right for a macro of one parameter, and of none.
          if (m.params.empty() && args.size() == 1 && args[0].empty()) args.clear();
          return std::pair{std::move(args), t};
        }
        --depth;
      } else if (t.is(",") && depth == 0 && !(m.variadic && args.size() == m.params.size())) {
        args.emplace_back();
        continue;
      }
      if (t.bol) t.space = true;
      t.bol = false;
      args.back().push_back(std::move(t));
    }
  }

  Token stringize(const std::vector<Token>& arg, const Token& at) {
    std::string s;
    for (std::size_t i = 0; i < arg.size(); ++i) {
      if (i != 0 && arg[i].space) s += ' ';
      if (arg[i].kind == Tok::String || arg[i].kind == Tok::Char) {
        s += escape_string(arg[i].text);
      } else {
        s += arg[i].text;
      }
    }
    Token t = at;
    t.kind = Tok::String;
    t.text = "\"" + s + "\"";
    return t;
  }

  /// A token a ## makes of two, or both where they don't make one; an error is put where the
  /// macro was used (`at`), as the compilers put it.
  std::vector<Token> paste(const Token& a, const Token& b, const Token& at) {
    std::vector<Token> made = lex_fragment(a.text + b.text, a.file, a.line);
    if (made.size() == 1) {
      made[0].space = a.space;
      made[0].column = a.column;
      return made;
    }
    // GCC's own extension allows ", ##" to leave the comma; otherwise it's an error, and both stay.
    if (!(a.is(","))) error(at, "pasting \"" + a.text + "\" and \"" + b.text + "\" does not give a valid preprocessing token");
    Token second = b;
    second.space = false;
    return {a, second};
  }

  /// A macro's body with its parameters replaced (C17 6.10.3.1 to 6.10.3.3).
  std::vector<Token> substitute(const Macro& m, const std::vector<std::vector<Token>>& args, const Token& name) {
    struct Piece {
      Token token;
      bool op = false;           ///< a ## of the body
      bool placemarker = false;  ///< an empty argument beside a ##
    };
    const auto param = [&](const Token& t) -> int {
      if (t.kind != Tok::Ident) return -1;
      for (std::size_t i = 0; i < m.params.size(); ++i) {
        if (m.params[i] == t.text) return static_cast<int>(i);
      }
      return -1;
    };
    const auto arg_of = [&](int i) -> const std::vector<Token>& {
      static const std::vector<Token> none;
      return static_cast<std::size_t>(i) < args.size() ? args[static_cast<std::size_t>(i)] : none;
    };
    const int va = m.variadic ? static_cast<int>(m.params.size()) - 1 : -1;
    std::map<int, std::vector<Token>> expanded_args;
    const auto expanded = [&](int i) -> const std::vector<Token>& {
      auto it = expanded_args.find(i);
      if (it == expanded_args.end()) it = expanded_args.emplace(i, expand_list(arg_of(i))).first;
      return it->second;
    };
    std::vector<Piece> out;
    const std::vector<Token>& body = m.body;
    const auto add = [&](const std::vector<Token>& tokens, const Token& where, bool beside_op, bool argument) {
      if (tokens.empty()) {
        if (beside_op) out.push_back({where, false, true});
        return;
      }
      for (std::size_t k = 0; k < tokens.size(); ++k) {
        Piece p{tokens[k]};
        if (k == 0) p.token.space = where.space;
        // An argument's token keeps where it was written, for messages.
        if (argument && p.token.spell_line == 0 && p.token.file >= 0) {
          p.token.spell_file = p.token.file;
          p.token.spell_line = p.token.line;
          p.token.spell_column = p.token.column;
        }
        out.push_back(std::move(p));
      }
    };
    for (std::size_t i = 0; i < body.size(); ++i) {
      const Token& t = body[i];
      const bool after_op = !out.empty() && out.back().op;
      const bool before_op = i + 1 < body.size() && body[i + 1].is("##");
      if (m.function && t.is("#") && i + 1 < body.size()) {
        if (const int p = param(body[i + 1]); p >= 0) {
          Token s = stringize(arg_of(p), body[i + 1]);
          s.space = t.space;
          out.push_back({std::move(s)});
          ++i;
          continue;
        }
      }
      if (t.is("##") && !out.empty()) {
        // GCC's ", ## __VA_ARGS__": with no variadic arguments the comma goes.
        if (va >= 0 && i + 1 < body.size() && param(body[i + 1]) == va && out.back().token.is(",")) {
          if (arg_of(va).empty()) {
            out.pop_back();
          } else {
            add(arg_of(va), body[i + 1], false, true);
          }
          ++i;
          continue;
        }
        Piece op{t};
        op.op = true;
        out.push_back(std::move(op));
        continue;
      }
      if (t.kind == Tok::Ident && t.text == "__VA_OPT__" && m.variadic && i + 1 < body.size() && body[i + 1].is("(")) {
        // __VA_OPT__(…): what it holds where there are variadic arguments, else nothing.
        int depth = 0;
        std::size_t end = i + 1;
        for (; end < body.size(); ++end) {
          if (body[end].is("(")) ++depth;
          if (body[end].is(")") && --depth == 0) break;
        }
        Macro inner = m;
        inner.body.assign(body.begin() + static_cast<std::ptrdiff_t>(i + 2), body.begin() + static_cast<std::ptrdiff_t>(std::min(end, body.size())));
        const bool any = !expanded(va).empty();
        add(any ? substitute(inner, args, name) : std::vector<Token>{}, t, after_op || (end + 1 < body.size() && body[end + 1].is("##")), false);
        i = end;
        continue;
      }
      if (const int p = param(t); p >= 0) {
        if (after_op || before_op) {
          add(arg_of(p), t, true, true);
        } else {
          add(expanded(p), t, false, true);
        }
        continue;
      }
      out.push_back({t});
    }
    // The ## operators, left to right.
    std::vector<Piece> joined;
    for (std::size_t i = 0; i < out.size(); ++i) {
      if (out[i].op && !joined.empty() && i + 1 < out.size()) {
        Piece left = std::move(joined.back());
        joined.pop_back();
        const Piece& right = out[i + 1];
        if (left.placemarker) {
          joined.push_back(right);
          if (!right.placemarker) joined.back().token.space = left.token.space;
        } else if (right.placemarker) {
          joined.push_back(std::move(left));
        } else {
          for (Token& made : paste(left.token, right.token, name)) joined.push_back({std::move(made)});
        }
        ++i;
        continue;
      }
      if (out[i].op) continue;  // at an end: an error #define has said
      joined.push_back(std::move(out[i]));
    }
    std::vector<Token> result;
    for (Piece& p : joined) {
      if (!p.placemarker) result.push_back(std::move(p.token));
    }
    return result;
  }

  /// A built-in macro's expansion (__FILE__, __LINE__ …); none for a name that isn't one.
  std::optional<std::vector<Token>> builtin(const Token& t) {
    Token out = t;
    out.hide = nullptr;
    if (t.text == "__FILE__" || t.text == "__BASE_FILE__") {
      const int file = t.text == "__FILE__" ? t.file : (stack.empty() ? t.file : stack.front().presumed);
      out.kind = Tok::String;
      out.text = "\"" + escape_string(file >= 0 ? self.files_[static_cast<std::size_t>(file)] : "") + "\"";
      return std::vector<Token>{out};
    }
    if (t.text == "__LINE__" || t.text == "__COUNTER__" || t.text == "__INCLUDE_LEVEL__") {
      out.kind = Tok::Number;
      out.text = std::to_string(t.text == "__LINE__" ? t.line : t.text == "__COUNTER__" ? counter++ : std::max<int>(0, static_cast<int>(stack.size()) - 1));
      return std::vector<Token>{out};
    }
    if (t.text == "__DATE__" || t.text == "__TIME__" || t.text == "__TIMESTAMP__") {
      const std::time_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
      std::tm tm{};
      localtime_r(&now, &tm);
      char buf[64];
      std::strftime(buf, sizeof(buf), t.text == "__DATE__" ? "%b %e %Y" : t.text == "__TIME__" ? "%H:%M:%S" : "%a %b %e %H:%M:%S %Y", &tm);
      out.kind = Tok::String;
      out.text = "\"" + std::string(buf) + "\"";
      return std::vector<Token>{out};
    }
    return std::nullopt;
  }

  /// Expands the macro `t` names, reading its arguments from `in`, and puts the result back in
  /// front of it: true where it did.
  bool expand(Token& t, Input& in) {
    if (t.kind != Tok::Ident || t.hidden(t.text)) return false;
    const auto it = macros.find(t.text);
    if (it == macros.end()) {
      if (auto b = builtin(t)) {
        put_back(in, std::move(*b), t, nullptr);
        return true;
      }
      return false;
    }
    const Macro& m = it->second;
    if (!m.function) {
      put_back(in, m.body, t, hide_add(t.hide, m.name));
      return true;
    }
    const Token* p = in.peek();
    if (p == nullptr || !p->is("(")) return false;
    const Token paren = in.get();
    auto args = arguments(in, m, t);
    if (!args) {
      in.unget(paren);
      return false;
    }
    const std::size_t needed = m.params.size();
    const std::size_t given = args->first.size();
    if (m.variadic ? given + 1 < needed : given != needed) {
      if (!(needed == 1 && given == 0)) {
        error(t, "macro \"" + m.name + "\" passed " + std::to_string(given) + " arguments, but takes " + std::to_string(needed));
        return true;  // the invocation goes, as GCC's does
      }
    }
    const HideSet hide = hide_add(hide_intersection(t.hide, args->second.hide), m.name);
    put_back(in, substitute(m, args->first, t), t, hide);
    return true;
  }

  /// An expansion put in front of what's next, at the macro's place, each token with the hide set.
  void put_back(Input& in, std::vector<Token> tokens, const Token& at, const HideSet& hide) {
    for (std::size_t i = 0; i < tokens.size(); ++i) {
      Token& t = tokens[i];
      t.file = at.file;
      t.line = at.line;
      t.column = at.column;
      t.bol = false;
      t.from_macro = true;
      if (hide != nullptr) t.hide = hide_union(t.hide, hide);
      if (i == 0) t.space = at.space;
    }
    for (auto it = tokens.rbegin(); it != tokens.rend(); ++it) in.unget(std::move(*it));
  }

  /// Tokens with every macro in them expanded, on their own (an argument's pre-expansion). In an
  /// #if, a `defined` a macro makes keeps its operand as it is, as GCC and clang do.
  std::vector<Token> expand_list(const std::vector<Token>& tokens, bool in_if = false) {
    std::deque<Token> list(tokens.begin(), tokens.end());
    Input in{*this, &list};
    std::vector<Token> out;
    while (!list.empty()) {
      Token t = in.get();
      if (in_if && t.kind == Tok::Ident && t.text == "defined") {
        out.push_back(std::move(t));
        if (!list.empty() && list.front().is("(")) {
          for (int k = 0; k < 3 && !list.empty(); ++k) out.push_back(in.get());
        } else if (!list.empty() && list.front().kind == Tok::Ident) {
          out.push_back(in.get());
        }
        continue;
      }
      if (expand(t, in)) continue;
      out.push_back(std::move(t));
    }
    return out;
  }

  void define(const std::vector<Token>& line, const Token& at) {
    if (line.empty() || line[0].kind != Tok::Ident) {
      error(line.empty() ? at : line[0], "macro names must be identifiers");
      return;
    }
    Macro m;
    m.name = line[0].text;
    m.file = line[0].file;
    m.line = line[0].line;
    if (m.name == "defined") {
      error(line[0], "\"defined\" cannot be used as a macro name");
      return;
    }
    std::size_t i = 1;
    if (i < line.size() && line[i].is("(") && !line[i].space) {
      m.function = true;
      ++i;
      bool closed = false;
      while (i < line.size()) {
        const Token& p = line[i];
        if (p.is(")")) {
          closed = true;
          ++i;
          break;
        }
        if (p.is("...")) {
          m.variadic = true;
          m.params.emplace_back("__VA_ARGS__");
        } else if (p.kind == Tok::Ident) {
          m.params.push_back(p.text);
          if (i + 1 < line.size() && line[i + 1].is("...")) {
            m.variadic = true;  // GNU's named variadic parameter
            ++i;
          }
        } else if (!p.is(",")) {
          error(p, "expected parameter name, found \"" + p.text + "\"");
          return;
        }
        ++i;
      }
      if (!closed) {
        error(line[0], "missing ')' in macro parameter list");
        return;
      }
    }
    m.body.assign(line.begin() + static_cast<std::ptrdiff_t>(i), line.end());
    if (!m.body.empty()) {
      m.body.front().space = false;
      if (m.body.front().is("##") || m.body.back().is("##")) {
        error(m.body.front().is("##") ? m.body.front() : m.body.back(), "'##' cannot appear at either end of a macro expansion");
        return;
      }
    }
    for (Token& b : m.body) {
      b.bol = false;
      b.hide = nullptr;
    }
    if (const auto was = macros.find(m.name); was != macros.end() && was->second.file >= 0 && m.file >= 0) {
      const Macro& old = was->second;
      const bool same = old.function == m.function && old.params == m.params && spell(old.body) == spell(m.body);
      if (!same) warn(line[0], "\"" + m.name + "\" redefined");
    }
    defined_at[m.name] = defines++;
    macros[m.name] = std::move(m);
  }

  void define_text(const std::string& text) {
    Lexed l = lex(text, -1);
    std::size_t i = 0;
    while (i < l.tokens.size() && l.tokens[i].kind != Tok::Eof) {
      // "#define …" lines.
      if (l.tokens[i].is("#") && i + 1 < l.tokens.size() && l.tokens[i + 1].text == "define") {
        std::size_t end = i + 2;
        while (end < l.tokens.size() && !l.tokens[end].bol && l.tokens[end].kind != Tok::Eof) ++end;
        std::vector<Token> line(l.tokens.begin() + static_cast<std::ptrdiff_t>(i + 2), l.tokens.begin() + static_cast<std::ptrdiff_t>(end));
        for (Token& t : line) t.file = -1;
        define(line, line.empty() ? l.tokens[i] : line[0]);
        i = end;
        continue;
      }
      ++i;
    }
  }

  // --- #if --------------------------------------------------------------------------------

  /// A pp-number's value, as #if reads it.
  Value number(const Token& t) {
    std::string s = t.text;
    Value v;
    // The suffixes: u and l in any order and case, MSVC's i8 to i64, C23's wb.
    for (;;) {
      if (s.size() > 1 && (s.back() == 'u' || s.back() == 'U')) {
        v.unsign = true;
        s.pop_back();
      } else if (s.size() > 1 && (s.back() == 'l' || s.back() == 'L')) {
        s.pop_back();
      } else if (s.size() > 3 && (s.ends_with("i64") || s.ends_with("I64"))) {
        s.resize(s.size() - 3);
      } else if (s.size() > 3 && (s.ends_with("i32") || s.ends_with("i16"))) {
        s.resize(s.size() - 3);
      } else if (s.size() > 2 && (s.ends_with("i8") || s.ends_with("wb") || s.ends_with("WB"))) {
        s.resize(s.size() - 2);
      } else {
        break;
      }
    }
    int base = 10;
    std::size_t at = 0;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
      base = 16;
      at = 2;
    } else if (s.size() > 2 && s[0] == '0' && (s[1] == 'b' || s[1] == 'B')) {
      base = 2;
      at = 2;
    } else if (s.size() > 1 && s[0] == '0') {
      base = 8;
      at = 1;
    }
    if (at >= s.size() && base != 8) throw EvalError{"invalid integer constant \"" + t.text + "\"", t};
    for (; at < s.size(); ++at) {
      const char c = s[at];
      int d = -1;
      if (c >= '0' && c <= '9') d = c - '0';
      if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
      if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
      if (c == '.' || ((c == 'e' || c == 'E') && base == 10) || c == 'p' || c == 'P') throw EvalError{"floating constant in preprocessor expression", t};
      if (d < 0 || d >= base) throw EvalError{"invalid integer constant \"" + t.text + "\"", t};
      v.v = v.v * static_cast<std::uint64_t>(base) + static_cast<std::uint64_t>(d);
    }
    // A decimal constant too big for intmax_t is unsigned; so is any other past it.
    if (v.v > static_cast<std::uint64_t>(INT64_MAX)) v.unsign = true;
    return v;
  }

  /// A character constant's value: its characters as int, the last lowest (GCC's).
  static Value character(const Token& t) {
    std::string_view s = t.text;
    const bool wide = !s.starts_with('\'');
    s.remove_prefix(s.find('\'') + 1);
    if (s.ends_with('\'')) s.remove_suffix(1);
    std::uint64_t v = 0;
    int count = 0;
    for (std::size_t i = 0; i < s.size(); ++i) {
      std::uint64_t c = static_cast<unsigned char>(s[i]);
      if (s[i] == '\\' && i + 1 < s.size()) {
        const char e = s[++i];
        switch (e) {
          case 'n': c = '\n'; break;
          case 't': c = '\t'; break;
          case 'r': c = '\r'; break;
          case 'a': c = 7; break;
          case 'b': c = 8; break;
          case 'f': c = 12; break;
          case 'v': c = 11; break;
          case 'e': c = 27; break;
          case 'x': {
            c = 0;
            while (i + 1 < s.size() && std::isxdigit(static_cast<unsigned char>(s[i + 1])) != 0) {
              const char h = s[++i];
              c = c * 16 + static_cast<std::uint64_t>(h <= '9' ? h - '0' : (h | 0x20) - 'a' + 10);
            }
            break;
          }
          default:
            if (e >= '0' && e <= '7') {
              c = static_cast<std::uint64_t>(e - '0');
              for (int k = 0; k < 2 && i + 1 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '7'; ++k) c = c * 8 + static_cast<std::uint64_t>(s[++i] - '0');
            } else {
              c = static_cast<unsigned char>(e);
            }
        }
      }
      v = wide ? c : (v << 8) | (c & 0xff);
      ++count;
    }
    Value out;
    // A plain char is signed here (GCC on x86): one character sign-extends.
    if (!wide && count == 1 && v >= 0x80) v |= ~std::uint64_t{0xff};
    out.v = v;
    return out;
  }

  /// An operator #if knows (__has_include and its kind), as #ifdef and defined see it: there for
  /// the compiler of the predefined set, or as GCC and clang have them.
  [[nodiscard]] bool special_defined(const std::string& name) const {
    const PreprocessorOptions::Asks& asks = opt.asks;
    const bool gnu = macros.contains("__GNUC__") || macros.contains("__clang__");
    const bool clang = macros.contains("__clang__");
    if (name == "__has_include" || name == "__has_include_next") return true;
    if (asks.given) {
      // As the set's compiler has them.
      if (name == "__has_feature") return !asks.features.empty();
      if (name == "__has_extension") return !asks.extensions.empty();
      if (name == "__has_attribute" || name == "__has_cpp_attribute") return !asks.attributes.empty();
      if (name == "__has_c_attribute") return !asks.c_attributes.empty();
      if (name == "__has_builtin") return !asks.builtins.empty();
      return clang && (name == "__is_identifier" || name == "__has_declspec_attribute" || name == "__has_warning");
    }
    if (name == "__has_attribute" || name == "__has_builtin" || name == "__has_cpp_attribute" || name == "__has_c_attribute") return gnu;
    if (name == "__has_feature" || name == "__has_extension" || name == "__is_identifier" || name == "__has_declspec_attribute" ||
        name == "__has_warning") {
      return clang;
    }
    return false;
  }

  /// Whether #ifdef and defined see `name` as defined.
  [[nodiscard]] bool is_defined(const std::string& name) const {
    return macros.contains(name) || special_defined(name) || name == "__FILE__" || name == "__LINE__" || name == "__COUNTER__" ||
           name == "__DATE__" || name == "__TIME__" || name == "__INCLUDE_LEVEL__" || name == "__BASE_FILE__" || name == "__TIMESTAMP__";
  }

  /// `defined`, __has_include and their kind, done before the line's macros are expanded.
  std::vector<Token> special_operators(const std::vector<Token>& line) {
    std::vector<Token> out;
    const auto one = [](const Token& at, bool v) {
      Token t = at;
      t.kind = Tok::Number;
      t.text = v ? "1" : "0";
      t.hide = nullptr;
      return t;
    };
    const PreprocessorOptions::Asks& asks = opt.asks;
    const auto known_special = [this](const std::string& name) { return special_defined(name); };
    for (std::size_t i = 0; i < line.size(); ++i) {
      const Token& t = line[i];
      if (t.kind == Tok::Ident && t.text == "defined") {
        std::size_t k = i + 1;
        const bool paren = k < line.size() && line[k].is("(");
        if (paren) ++k;
        if (k >= line.size() || line[k].kind != Tok::Ident) throw EvalError{"operator \"defined\" requires an identifier", t};
        const std::string& name = line[k].text;
        const bool is = is_defined(name);
        if (paren) {
          if (k + 1 >= line.size() || !line[k + 1].is(")")) throw EvalError{"missing ')' after \"defined\"", t};
          ++k;
        }
        out.push_back(one(t, is));
        i = k;
        continue;
      }
      if (t.kind == Tok::Ident && known_special(t.text) && i + 1 < line.size() && line[i + 1].is("(")) {
        // Its argument, to the ')' that matches.
        std::size_t k = i + 2;
        int depth = 1;
        std::vector<Token> arg;
        for (; k < line.size(); ++k) {
          if (line[k].is("(")) ++depth;
          if (line[k].is(")") && --depth == 0) break;
          arg.push_back(line[k]);
        }
        if (k >= line.size()) throw EvalError{"missing ')' after \"" + t.text + "\"", t};
        bool v = false;
        if (t.text == "__has_include" || t.text == "__has_include_next") {
          v = header_found(arg, t.text == "__has_include_next", t).has_value();
        } else if (t.text == "__has_attribute" || t.text == "__has_c_attribute") {
          std::string name = arg.empty() ? std::string() : arg.back().text;
          if (name.size() > 4 && name.starts_with("__") && name.ends_with("__")) name = name.substr(2, name.size() - 4);
          if (asks.given) {
            v = (t.text == "__has_attribute" ? asks.attributes : asks.c_attributes).contains(name);
          } else {
            v = t.text == "__has_attribute" && std::ranges::find(kAttributes, name) != std::end(kAttributes);
          }
        } else if (t.text == "__has_builtin") {
          const std::string name = arg.empty() ? std::string() : arg.front().text;
          v = asks.given ? asks.builtins.contains(name) : name.starts_with("__builtin_") || name.starts_with("__sync_") || name.starts_with("__atomic_");
        } else if (t.text == "__has_feature" || t.text == "__has_extension") {
          const std::string name = arg.empty() ? std::string() : arg.front().text;
          if (asks.given) {
            v = (t.text == "__has_feature" ? asks.features : asks.extensions).contains(name);
          } else {
            v = name == "c_alignas" || name == "c_alignof" || name == "c_static_assert" || name == "c_generic_selections" || name == "c_atomic" ||
                name == "c_thread_local" || name == "attribute_deprecated_with_message" || name == "attribute_unavailable_with_message";
          }
        } else if (t.text == "__is_identifier") {
          v = true;
        }
        out.push_back(one(t, v));
        i = k;
        continue;
      }
      out.push_back(t);
    }
    return out;
  }

  /// #if's expression: its operators over intmax_t and uintmax_t, C's precedence.
  struct Evaluator {
    Impl& pp;
    const std::vector<Token>& t;
    std::size_t at = 0;
    int unevaluated = 0;  ///< inside an operand && || or ?: doesn't look at: its errors aren't

    [[nodiscard]] const Token& here() const {
      static const Token end;
      return at < t.size() ? t[at] : (t.empty() ? end : t.back());
    }
    bool take(std::string_view op) {
      if (at < t.size() && t[at].kind == Tok::Punct && t[at].text == op) {
        ++at;
        return true;
      }
      return false;
    }
    Value arith(Value a, Value b, std::string_view op, const Token& where) const {
      Value r;
      r.unsign = a.unsign || b.unsign;
      if (op == "*") r.v = r.unsign ? a.v * b.v : static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::uint64_t>(a.s()) * static_cast<std::uint64_t>(b.s())));
      if (op == "/" || op == "%") {
        if (b.v == 0) {
          if (unevaluated > 0) return Value{0, a.unsign || b.unsign};
          throw EvalError{"division by zero in #if", where};
        }
        if (r.unsign) {
          r.v = op == "/" ? a.v / b.v : a.v % b.v;
        } else if (a.s() == INT64_MIN && b.s() == -1) {
          r.v = op == "/" ? a.v : 0;
        } else {
          r.v = static_cast<std::uint64_t>(op == "/" ? a.s() / b.s() : a.s() % b.s());
        }
      }
      if (op == "+") r.v = a.v + b.v;
      if (op == "-") r.v = a.v - b.v;
      return r;
    }
    Value primary() {
      const Token& tok = here();
      if (take("(")) {
        Value v = comma();
        if (!take(")")) throw EvalError{"missing ')' in expression", here()};
        return v;
      }
      if (at >= t.size()) throw EvalError{"#if with no expression", tok};
      ++at;
      if (tok.kind == Tok::Number) return pp.number(tok);
      if (tok.kind == Tok::Char) return character(tok);
      if (tok.kind == Tok::Ident) return Value{};  // an identifier that isn't a macro is 0
      throw EvalError{"token \"" + tok.text + "\" is not valid in preprocessor expressions", tok};
    }
    Value unary() {
      if (take("+")) return unary();
      if (take("-")) {
        Value v = unary();
        v.v = 0 - v.v;
        return v;
      }
      if (take("~")) {
        Value v = unary();
        v.v = ~v.v;
        return v;
      }
      if (take("!")) return Value{unary().truth() ? 0U : 1U, false};
      return primary();
    }
    static int precedence(std::string_view op) {
      if (op == "*" || op == "/" || op == "%") return 10;
      if (op == "+" || op == "-") return 9;
      if (op == "<<" || op == ">>") return 8;
      if (op == "<" || op == ">" || op == "<=" || op == ">=") return 7;
      if (op == "==" || op == "!=") return 6;
      if (op == "&") return 5;
      if (op == "^") return 4;
      if (op == "|") return 3;
      if (op == "&&") return 2;
      if (op == "||") return 1;
      return -1;
    }
    Value binary(int min) {
      Value left = unary();
      for (;;) {
        if (at >= t.size() || t[at].kind != Tok::Punct) return left;
        const std::string op = t[at].text;
        const int p = precedence(op);
        if (p < min || p < 0) return left;
        const Token where = t[at];
        ++at;
        // && and || look at their right only as needed; it is still parsed.
        const bool skip = (op == "&&" && !left.truth()) || (op == "||" && left.truth());
        if (skip) ++unevaluated;
        Value right = binary(p + 1);
        if (skip) --unevaluated;
        if (op == "&&") {
          left = Value{left.truth() && right.truth() ? 1U : 0U, false};
        } else if (op == "||") {
          left = Value{left.truth() || right.truth() ? 1U : 0U, false};
        } else if (op == "<<" || op == ">>") {
          const std::int64_t n = right.unsign ? static_cast<std::int64_t>(std::min<std::uint64_t>(right.v, 64)) : right.s();
          const bool to_left = (op == "<<") == (n >= 0);
          const std::uint64_t by = static_cast<std::uint64_t>(n >= 0 ? n : -n);
          if (by >= 64) {
            left.v = to_left || left.unsign || left.s() >= 0 ? 0 : ~std::uint64_t{0};
          } else if (to_left) {
            left.v <<= by;
          } else {
            left.v = left.unsign ? left.v >> by : static_cast<std::uint64_t>(left.s() >> by);
          }
        } else if (p == 7 || p == 6) {
          const bool u = left.unsign || right.unsign;
          bool r = false;
          if (op == "==") r = left.v == right.v;
          if (op == "!=") r = left.v != right.v;
          if (op == "<") r = u ? left.v < right.v : left.s() < right.s();
          if (op == ">") r = u ? left.v > right.v : left.s() > right.s();
          if (op == "<=") r = u ? left.v <= right.v : left.s() <= right.s();
          if (op == ">=") r = u ? left.v >= right.v : left.s() >= right.s();
          left = Value{r ? 1U : 0U, false};
        } else if (op == "&" || op == "^" || op == "|") {
          const bool u = left.unsign || right.unsign;
          left.v = op == "&" ? left.v & right.v : op == "^" ? left.v ^ right.v : left.v | right.v;
          left.unsign = u;
        } else {
          left = arith(left, right, op, where);
        }
      }
    }
    Value conditional() {
      Value c = binary(1);
      if (!take("?")) return c;
      if (!c.truth()) ++unevaluated;
      Value a = comma();
      if (!c.truth()) --unevaluated;
      if (!take(":")) throw EvalError{"expected ':' in conditional expression", here()};
      if (c.truth()) ++unevaluated;
      Value b = conditional();
      if (c.truth()) --unevaluated;
      Value r = c.truth() ? a : b;
      r.unsign = a.unsign || b.unsign;
      return r;
    }
    Value comma() {
      Value v = conditional();
      while (take(",")) v = conditional();
      return v;
    }
  };

  /// An #if's or #elif's line: true where it holds. An error says so, and is false.
  bool condition(const std::vector<Token>& line, const Token& at) {
    try {
      std::vector<Token> e = expand_list(special_operators(line), true);
      // What a macro made of "defined" is taken as GCC takes it.
      e = special_operators(e);
      if (e.empty()) throw EvalError{"#" + at.text + " with no expression", at};
      Evaluator ev{*this, e};
      const Value v = ev.comma();
      if (ev.at != e.size()) throw EvalError{"missing binary operator before token \"" + e[ev.at].text + "\"", e[ev.at]};
      return v.truth();
    } catch (const EvalError& err) {
      error(err.at.line > 0 ? err.at : at, err.message);
      return false;
    }
  }

  // --- Includes ---------------------------------------------------------------------------

  /// A header's name as an #include or __has_include gives it: "x" or <x>, the tokens expanded
  /// first where they're neither. Quoted is what kind it is.
  std::optional<std::pair<std::string, bool>> header_name(std::vector<Token> tokens, const Token& at) {
    for (int round = 0; round < 2; ++round) {
      if (!tokens.empty() && tokens[0].kind == Tok::String && tokens[0].text.starts_with('"')) {
        return std::pair{tokens[0].text.substr(1, tokens[0].text.size() - 2), true};
      }
      if (!tokens.empty() && tokens[0].is("<")) {
        std::string name;
        for (std::size_t i = 1; i < tokens.size(); ++i) {
          if (tokens[i].is(">")) return std::pair{name, false};
          if (i > 1 && tokens[i].space) name += ' ';
          name += tokens[i].text;
        }
        error(at, "missing terminating > character");
        return std::nullopt;
      }
      tokens = expand_list(tokens);
    }
    error(at, "#include expects \"FILENAME\" or <FILENAME>");
    return std::nullopt;
  }

  /// Where a header is: its file and the include path it was found in (-1 for its includer's folder).
  std::optional<std::pair<std::filesystem::path, int>> find_header(const std::string& name, bool quoted, bool next) {
    const std::filesystem::path p(name);
    std::error_code ec;
    (void)ec;
    if (p.is_absolute()) {
      if (const auto found = regular(p)) return std::pair{found->lexically_normal(), -1};
      return std::nullopt;
    }
    std::size_t first = 0;
    if (next && !stack.empty() && stack.back().found_at >= 0) first = static_cast<std::size_t>(stack.back().found_at) + 1;
    if (quoted && !next && !stack.empty()) {
      // Its includer's folder: an #include_next in it goes on after where its includer was found.
      if (const auto here = regular(stack.back().path.parent_path() / p)) return std::pair{here->lexically_normal(), stack.back().found_at};
    }
    for (std::size_t i = first; i < opt.include_paths.size(); ++i) {
      if (const auto candidate = regular(absolute(std::filesystem::path(opt.include_paths[i]) / p))) return std::pair{*candidate, static_cast<int>(i)};
    }
    return std::nullopt;
  }

  std::optional<std::pair<std::filesystem::path, int>> header_found(const std::vector<Token>& arg, bool next, const Token& at) {
    auto name = header_name(arg, at);
    if (!name) return std::nullopt;
    return find_header(name->first, name->second, next);
  }

  void include(const Token& at, bool next, bool import) {
    std::vector<Token> line = rest_of_line();
    auto name = header_name(line, at);
    if (!name) return;
    if (next && stack.size() <= 1) next = false;  // #include_next in the main file is #include
    auto where = find_header(name->first, name->second, next);
    if (!where) {
      error(at, name->first + ": No such file or directory");
      return;
    }
    if (once.contains(where->first)) return;
    if (const auto g = guards.find(where->first); g != guards.end() && macros.contains(g->second)) return;
    if (import) once.insert(where->first);
    if (stack.size() >= kMaxIncludeDepth) {
      error(at, "#include nested depth " + std::to_string(stack.size()) + " exceeds maximum of " + std::to_string(kMaxIncludeDepth));
      return;
    }
    open(where->first, where->second, at.line, &at);
  }

  // --- Conditionals -----------------------------------------------------------------------

  /// Skips a group whose condition doesn't hold, to the #elif, #else or #endif that ends it,
  /// which is left to be read.
  void skip_group() {
    int depth = 0;
    Source& s = stack.back();
    for (;;) {
      const Token& t = s.tokens[s.at];
      if (t.kind == Tok::Eof) return;
      if (t.is("#") && t.bol && s.at + 1 < s.tokens.size() && !s.tokens[s.at + 1].bol) {
        const std::string& d = s.tokens[s.at + 1].text;
        if (d == "if" || d == "ifdef" || d == "ifndef") {
          ++depth;
        } else if (d == "endif") {
          if (depth == 0) return;
          --depth;
        } else if ((d == "elif" || d == "else" || d == "elifdef" || d == "elifndef") && depth == 0) {
          return;
        }
      }
      ++s.at;
    }
  }

  void conditional(const std::string& d, const Token& at) {
    if (d == "if" || d == "ifdef" || d == "ifndef") {
      std::vector<Token> line = rest_of_line();
      bool holds = false;
      if (d == "if") {
        holds = condition(line, at);
      } else if (line.empty() || line[0].kind != Tok::Ident) {
        error(at, "no macro name given in #" + d + " directive");
      } else {
        holds = is_defined(line[0].text) == (d == "ifdef");
      }
      conds.push_back({holds, false, at});
      if (!holds) skip_group();
      return;
    }
    if (conds.empty() || (!stack.empty() && conds.size() <= stack.back().cond_depth)) {
      error(at, "#" + d + " without #if");
      (void)rest_of_line();
      return;
    }
    Cond& c = conds.back();
    if (d == "endif") {
      (void)rest_of_line();
      conds.pop_back();
      return;
    }
    if (c.in_else) {
      error(at, "#" + d + " after #else");
      (void)rest_of_line();
      skip_group();
      return;
    }
    if (d == "else") {
      (void)rest_of_line();
      c.in_else = true;
      if (c.taken) {
        skip_group();
      } else {
        c.taken = true;
      }
      return;
    }
    // #elif, #elifdef, #elifndef.
    std::vector<Token> line = rest_of_line();
    if (c.taken) {
      skip_group();
      return;
    }
    bool holds = false;
    if (d == "elif") {
      holds = condition(line, at);
    } else if (!line.empty() && line[0].kind == Tok::Ident) {
      holds = is_defined(line[0].text) == (d == "elifdef");
    }
    c.taken = holds;
    if (!holds) skip_group();
  }

  // --- Directives -------------------------------------------------------------------------

  void line_directive(std::vector<Token> line, const Token& at, bool gnu) {
    line = expand_list(line);
    if (line.empty() || line[0].kind != Tok::Number) {
      error(at, "\"" + (line.empty() ? std::string() : line[0].text) + "\" after #line is not a positive integer");
      return;
    }
    const int n = std::atoi(line[0].text.c_str());
    Source& s = stack.back();
    // The line after this one is line n.
    const int physical_next = at.line - s.line_delta + 1;
    s.line_delta = n - physical_next;
    if (line.size() > 1 && line[1].kind == Tok::String) s.presumed = intern(destringize(line[1].text));
    (void)gnu;
  }

  /// A #pragma's text: kept for the parser where it's about layout, carried out where it's the
  /// preprocessor's, else passed by.
  void pragma(const std::vector<Token>& line, const Token& at) {
    if (line.empty()) return;
    const std::string& first = line[0].text;
    if (first == "once") {
      if (!stack.empty()) once.insert(stack.back().path);
      return;
    }
    if (first == "push_macro" || first == "pop_macro") {
      if (line.size() < 4 || !line[1].is("(") || line[2].kind != Tok::String) {
        warn(at, "#pragma " + first + " takes (\"NAME\")");
        return;
      }
      const std::string name = destringize(line[2].text);
      if (first == "push_macro") {
        const auto it = macros.find(name);
        pushed[name].push_back(it != macros.end() ? std::optional(it->second) : std::nullopt);
      } else if (auto& saved = pushed[name]; !saved.empty()) {
        if (saved.back()) {
          macros[name] = *saved.back();
        } else {
          macros.erase(name);
        }
        saved.pop_back();
      }
      return;
    }
    if (first == "GCC" && line.size() > 1 && (line[1].text == "error" || line[1].text == "warning")) {
      report(line[1].text == "error" ? Diagnostic::Level::Error : Diagnostic::Level::Warning, at, spell({line.begin() + 2, line.end()}));
      return;
    }
    const bool layout = first == "pack" || first == "ms_struct" || first == "options" || first == "align";
    if (!layout) return;
    Token p = at;
    p.kind = Tok::Pragma;
    p.text = spell(line);
    p.hide = nullptr;
    p.space = false;
    pending.push_back(std::move(p));
  }

  void directive(const Token& hash) {
    const Token* peeked = peek_file();
    if (peeked == nullptr || peeked->kind == Tok::Eof || (peeked->bol && !peeked->from_macro)) return;  // the null directive
    Token name = read();
    const std::string& d = name.text;
    if (name.kind == Tok::Number) {
      // GNU's line marker: # N "file" flags.
      std::vector<Token> line = rest_of_line();
      line.insert(line.begin(), name);
      line_directive(std::move(line), hash, true);
      return;
    }
    if (d == "define") return define(rest_of_line(), name);
    if (d == "undef") {
      std::vector<Token> line = rest_of_line();
      if (line.empty() || line[0].kind != Tok::Ident) {
        error(name, "no macro name given in #undef directive");
      } else {
        macros.erase(line[0].text);
      }
      return;
    }
    if (d == "include" || d == "include_next" || d == "import") return include(name, d == "include_next", d == "import");
    if (d == "if" || d == "ifdef" || d == "ifndef" || d == "elif" || d == "elifdef" || d == "elifndef" || d == "else" || d == "endif") {
      return conditional(d, name);
    }
    if (d == "line") return line_directive(rest_of_line(), hash, false);
    if (d == "error" || d == "warning") {
      report(d == "error" ? Diagnostic::Level::Error : Diagnostic::Level::Warning, name, "#" + d + " " + spell(rest_of_line()));
      return;
    }
    if (d == "pragma") return pragma(rest_of_line(), name);
    if (d == "ident" || d == "sccs" || d == "assert" || d == "unassert") {
      (void)rest_of_line();
      return;
    }
    error(name, "invalid preprocessing directive #" + d);
    (void)rest_of_line();
  }

  // --- Output ---------------------------------------------------------------------

  void write(const Token& t) {
    std::string& out = self.output_;
    if (t.kind == Tok::Pragma) {
      if (!out_bol) out += '\n';
      out += "#pragma " + t.text + "\n";
      ++out_line;
      out_bol = true;
      return;
    }
    if (t.file != out_file || t.line < out_line || t.line > out_line + 8) {
      if (!out_bol) out += '\n';
      const std::string name = t.file >= 0 ? self.files_[static_cast<std::size_t>(t.file)] : std::string("<command line>");
      out += "# " + std::to_string(t.line) + " \"" + escape_string(name) + "\"\n";
      out_file = t.file;
      out_line = t.line;
      out_bol = true;
    }
    while (out_line < t.line) {
      out += '\n';
      ++out_line;
      out_bol = true;
    }
    if (!out_bol && (t.space || would_join(out_last, t))) out += ' ';
    out += t.text;
    out_bol = false;
    out_last = t;
  }

  // --- The stream the parser reads --------------------------------------------------------

  Token next() {
    for (;;) {
      if (stopped) {
        Token eof;
        eof.kind = Tok::Eof;
        return eof;
      }
      Token t = read();
      tick.tick([&] {
        ParseProgress at;
        at.stage = ParseProgress::Stage::Preprocessing;
        at.file = t.file >= 0 && t.file < static_cast<int>(self.files_.size()) ? self.files_[static_cast<std::size_t>(t.file)] : std::string();
        at.line = t.line;
        return at;
      });
      if (t.kind == Tok::Eof) return t;
      if (t.is("#") && t.bol && !t.from_macro) {
        directive(t);
        continue;
      }
      if (t.kind == Tok::Ident && (t.text == "_Pragma" || t.text == "__pragma") && !t.hidden(t.text)) {
        if (pragma_operator(t)) continue;
      }
      Input in{*this};
      if (expand(t, in)) continue;
      if (opt.keep_output) write(t);
      return t;
    }
  }

  /// _Pragma("…") and MSVC's __pragma(…): a #pragma's text from a macro.
  bool pragma_operator(const Token& t) {
    const Token* p = peek_file();
    if (p == nullptr || !p->is("(")) return false;
    (void)read();
    std::vector<Token> inside;
    int depth = 1;
    for (;;) {
      const Token* q = peek_file();
      if (q == nullptr || q->kind == Tok::Eof) break;
      Token x = read();
      if (x.is("(")) ++depth;
      if (x.is(")") && --depth == 0) break;
      inside.push_back(std::move(x));
    }
    std::vector<Token> line;
    if (t.text == "_Pragma") {
      if (inside.size() != 1 || inside[0].kind != Tok::String) {
        error(t, "_Pragma takes a parenthesized string literal");
        return true;
      }
      line = lex_fragment(destringize(inside[0].text), t.file, t.line);
    } else {
      line = std::move(inside);
    }
    const std::size_t before = pending.size();
    pragma(line, t);
    // What it gave the parser goes next, ahead of what was already put back.
    if (pending.size() > before) {
      Token made = std::move(pending.back());
      pending.pop_back();
      pending.push_front(std::move(made));
    }
    return true;
  }
};

Preprocessor::Preprocessor(PreprocessorOptions options) : impl_(std::make_unique<Impl>(*this, std::move(options))) {
  Impl& p = *impl_;
  p.define_text(p.opt.predefines);
  for (const std::string& d : p.opt.defines) {
    const auto eq = d.find('=');
    p.define_text("#define " + (eq == std::string::npos ? d + " 1" : d.substr(0, eq) + " " + d.substr(eq + 1)) + "\n");
  }
  for (const std::string& u : p.opt.undefines) p.macros.erase(u);
}

Preprocessor::~Preprocessor() = default;

void Preprocessor::add_file(const std::string& name) { impl_->queued.push_back(name); }

Token Preprocessor::next() { return impl_->next(); }

void Preprocessor::report(Diagnostic::Level level, const Token& at, std::string message) { impl_->report(level, at, std::move(message)); }

std::vector<std::pair<const Macro*, std::vector<Token>>> Preprocessor::object_macros() {
  std::vector<std::pair<const Macro*, std::uint64_t>> defined;
  for (const auto& [name, m] : impl_->macros) {
    if (m.function || m.file < 0 || m.body.empty()) continue;
    defined.emplace_back(&m, impl_->defined_at[name]);
  }
  std::ranges::sort(defined, {}, &std::pair<const Macro*, std::uint64_t>::second);
  std::vector<std::pair<const Macro*, std::vector<Token>>> out;
  for (const auto& [m, order] : defined) {
    Token name;
    name.kind = Tok::Ident;
    name.text = m->name;
    name.file = m->file;
    name.line = m->line;
    std::vector<Token> body = m->body;
    for (Token& t : body) t.hide = hide_add(t.hide, m->name);
    out.emplace_back(m, impl_->expand_list(body));
  }
  return out;
}

}  // namespace geryon::cparse::c17
