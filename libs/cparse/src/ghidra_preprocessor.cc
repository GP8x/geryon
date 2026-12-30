// Ghidra 12.2's PreProcessor (CPP.jj), ported statement for statement. The lexer and the
// syntactic lookahead are translated from the generated Java (gen/pp_*); the productions and
// their actions are written here in the generated parser's shape, each switch, loop and jj_la1
// index as Java has it, so that choices and error messages come out the same. CPP.jj comes from a C
// preprocessor grammar for JavaCC, (C) Copyright Malome T. Khomo 1999: see NOTICE.

#include "geryon/cparse/ghidra_preprocessor.hh"

#include <sys/stat.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include "define_table.hh"
#include "expression_evaluator.hh"
#include "gen/pp_constants.hh"
#include "gen/pp_token_manager.hh"
#include "javacc.hh"
#include "jlang.hh"
#include "monitor_tick.hh"

namespace geryon::cparse {

using jlang::jstring;
using jlang::jview;

namespace pp {
namespace {

// --- java.io.File, as far as PreProcessor uses it ---------------------------------------------

/// UnixFileSystem.normalize: no doubled separators, no trailing one (but "/").
jstring normalize(jview p) {
  jstring out;
  out.reserve(p.size());
  char16_t prev = 0;
  for (const char16_t c : p) {
    if (c == u'/' && prev == u'/') continue;
    out.push_back(c);
    prev = c;
  }
  if (out.size() > 1 && out.back() == u'/') out.pop_back();
  return out;
}

struct FileNotFound {
  jstring message;  // FileNotFoundException.getMessage(): "<path> (<reason>)"
};

class JFile {
 public:
  JFile(const std::filesystem::path* cwd, jview path) : cwd_(cwd), path_(normalize(path)) {}
  /// new File(parent, child).
  JFile(const std::filesystem::path* cwd, const std::optional<jstring>& parent, jview child) : cwd_(cwd) {
    if (!parent) {
      path_ = normalize(child);
    } else if (parent->empty()) {
      path_ = u"/" + normalize(child);
      path_ = normalize(path_);
    } else {
      const jstring p = normalize(*parent);
      const jstring c = normalize(child);
      if (c.empty()) {
        path_ = p;
      } else if (p == u"/") {
        path_ = c.starts_with(u"/") ? c : u"/" + c;
      } else {
        path_ = c.starts_with(u"/") ? p + c : p + u"/" + c;
      }
    }
  }
  [[nodiscard]] const jstring& path() const { return path_; }
  [[nodiscard]] jstring getName() const {
    const auto i = jlang::last_index_of(path_, u'/');
    return jlang::substring(path_, i + 1);
  }
  [[nodiscard]] std::optional<jstring> getParent() const {
    const auto index = jlang::last_index_of(path_, u'/');
    const std::ptrdiff_t prefix = path_.starts_with(u"/") ? 1 : 0;
    if (index < prefix) {
      if (prefix > 0 && static_cast<std::ptrdiff_t>(path_.size()) > prefix) return jlang::substring(path_, 0, prefix);
      return std::nullopt;
    }
    return jlang::substring(path_, 0, index);
  }
  [[nodiscard]] std::optional<JFile> getParentFile() const {
    auto p = getParent();
    if (!p) return std::nullopt;
    return JFile(cwd_, *p);
  }
  [[nodiscard]] jstring getAbsolutePath() const {
    if (path_.starts_with(u"/")) return path_;
    const jstring dir = jlang::from_utf8(cwd_->string());
    if (path_.empty()) return dir;
    return dir.ends_with(u"/") ? dir + path_ : dir + u"/" + path_;
  }
  [[nodiscard]] std::filesystem::path os_path() const {
    const std::filesystem::path p(jlang::to_utf8(path_));
    return p.is_absolute() ? p : *cwd_ / p;
  }
  [[nodiscard]] bool exists() const {
    struct stat st{};
    return ::stat(os_path().c_str(), &st) == 0;
  }
  [[nodiscard]] bool isFile() const {
    struct stat st{};
    return ::stat(os_path().c_str(), &st) == 0 && S_ISREG(st.st_mode);
  }
  [[nodiscard]] bool isDirectory() const {
    struct stat st{};
    return ::stat(os_path().c_str(), &st) == 0 && S_ISDIR(st.st_mode);
  }
  /// listFiles(): readdir's order.
  [[nodiscard]] std::vector<JFile> listFiles() const {
    std::vector<JFile> out;
    std::error_code ec;
    for (std::filesystem::directory_iterator it(os_path(), ec), end; !ec && it != end; it.increment(ec)) {
      out.emplace_back(cwd_, path_, jlang::from_utf8(it->path().filename().string()));
    }
    return out;
  }
  /// new FileInputStream(this), read whole: its bytes, or FileNotFoundException.
  [[nodiscard]] std::string open() const {
    std::ifstream in(os_path(), std::ios::binary);
    struct stat st{};
    const bool dir = ::stat(os_path().c_str(), &st) == 0 && S_ISDIR(st.st_mode);
    if (!in || dir) {
      const int err = dir ? EISDIR : errno;
      throw FileNotFound{path_ + u" (" + jlang::from_utf8(std::strerror(err != 0 ? err : ENOENT)) + u")"};
    }
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  }

 private:
  const std::filesystem::path* cwd_;
  jstring path_;
};

/// A FileInputStream: the bytes, read as the parser's stream reads them.
using FileStream = std::optional<std::string>;

// --- Output -----------------------------------------------------------------------------------

/// The PrintStream over the ByteArrayOutputStream: UTF-8, a surrogate pair split across prints
/// kept whole, an unpaired surrogate as '?'.
class Output {
 public:
  /// setOutputStream(new FileOutputStream(path)): what follows goes to that file.
  bool redirect(const std::filesystem::path& path) {
    auto f = std::make_unique<std::ofstream>(path, std::ios::binary | std::ios::trunc);
    if (!*f) return false;
    file_ = std::move(f);
    pending_.reset();
    return true;
  }
  void print(jview text) {
    if (text.empty()) return;
    jstring s;
    if (pending_) {
      s.push_back(*pending_);
      pending_.reset();
    }
    s.append(text);
    if (!s.empty() && s.back() >= 0xd800 && s.back() <= 0xdbff) {
      pending_ = s.back();
      s.pop_back();
    }
    if (file_) {
      *file_ << java_encode_utf8(s);
      file_->flush();
    } else {
      bytes_ += java_encode_utf8(s);
    }
  }
  [[nodiscard]] const std::string& bytes() const { return bytes_; }

 private:
  std::string bytes_;
  std::optional<char16_t> pending_;
  std::unique_ptr<std::ofstream> file_;
};

// --- What the preprocessors of one parse share ------------------------------------------------

struct Shared {
  explicit Shared(std::filesystem::path dir) : cwd(std::move(dir)) {}
  std::filesystem::path cwd;
  DefineTable defs;
  std::vector<PPRef> execStack;
  std::unordered_set<jstring> files;
  std::vector<jstring> fileStack;
  std::vector<jstring> pathList;
  Output out;
  std::unordered_map<jstring, int> alreadyDone;
  jstring parseMessages;
  MonitorTick tick{256};  ///< the parse's monitor, looked at as lines and directives are read
};

PPRef pp_from(int kind, jstring image, int line) {
  auto t = std::make_shared<PPToken>();
  t->kind = kind;
  t->image = std::move(image);
  t->beginLine = line;
  return t;
}
/// new PPToken(Token): kind, image and line; truth, comparison and contradict cleared.
PPRef pp_token(const TokenRef& tk) { return pp_from(tk->kind, tk->image, tk->beginLine); }
PPRef pp_token(const PPRef& tk) { return pp_from(tk->kind, tk->image, tk->beginLine); }
/// new PPToken(PPToken): truth, comparison and contradict kept too.
PPRef pp_copy(const PPRef& p) {
  auto t = pp_from(p->kind, p->image, p->beginLine);
  t->truth = p->truth;
  t->comparison = p->comparison;
  t->contradict = p->contradict;
  return t;
}
/// new PPToken(String).
PPRef pp_str(jstring s) { return pp_from(0, std::move(s), 0); }

void setTruth(const PPRef& t, bool truth) {
  t->truth = truth;
  t->contradict = false;
}
bool getTruth(const PPRef& t) { return t->contradict ? !t->truth : t->truth; }

/// Vector.toString / Stack.toString of tokens: "[a, b]".
jstring list_text(const std::vector<PPRef>& v) {
  jstring out = u"[";
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (i != 0) out += u", ";
    out += v[i]->image;
  }
  return out + u"]";
}

jstring bool_text(bool b) { return b ? u"true" : u"false"; }

// --- The parser -------------------------------------------------------------------------------

class PreProcessor {
 public:
  /// PreProcessor(): this(System.in), no file yet.
  explicit PreProcessor(Shared& sh) : sh_(sh) { init_parser(jstring()); }
  /// PreProcessor(PreProcessor parent): the parent's tables, line-by-line state of its own.
  explicit PreProcessor(PreProcessor& parent)
      : sh_(parent.sh_), ifDepth(parent.ifDepth), shift(parent.shift), verboseLevel(parent.verboseLevel) {
    init_parser(jstring());
  }

  // ---- What CParserUtils calls

  void setArgs(const std::vector<jstring>& args) { shift = getopt(args); }
  void addIncludePaths(const std::vector<jstring>& paths) {
    for (const auto& p : paths) addIncludePath(p);
  }

  bool parse(jstring filename) {
    if (verboseLevel == 1) addParseMessage(std::nullopt, u"PreProcessor:  Reading from file " + filename + u" . . .");
    FileStream fis;
    try {
      fis = JFile(&sh_.cwd, filename).open();
    } catch (const FileNotFound&) {
    }
    if (!fis) {
      for (const auto& dir : sh_.pathList) {
        auto iFile = getFile(dir, filename);
        fis = getFIS(iFile);
        if (fis) {
          filename = iFile->getAbsolutePath();
          break;
        }
      }
    }
    if (!fis) {
      addParseMessage(std::nullopt, u"PreProcessor:  File " + filename + u" not found.");
      return false;
    }
    sh_.fileStack.push_back(filename);
    sh_.alreadyDone.clear();
    ReInit(std::move(*fis));
    try {
      Input();
      sh_.fileStack.pop_back();
      if (sh_.fileStack.empty() && verboseLevel == 1) {
        addParseMessage(std::nullopt, u"PreProcessor:  Java program parsed successfully.");
      }
    } catch (const ParseException& e) {
      addParseMessage(filename, u"PreProcessor Parse Error:  " + e.text());
      throw;
    } catch (const TokenMgrError& e) {
      addParseMessage(filename, u"PreProcessor Token Error:  " + e.message);
      throw;
    }
    return true;
  }

 private:
  Shared& sh_;
  bool emitExecSwitch = true;
  int ifDepth = 0;
  int shift = 0;
  int verboseLevel = 0;

  // ---- The generated parser's state and runtime
#include "gen/pp_lookahead.inc"
#include "jj_runtime.inc"

  // ---- PreProcessor's own methods

  [[nodiscard]] jstring curFileStackTop() const { return sh_.fileStack.empty() ? jstring() : sh_.fileStack.back(); }

  PPRef getDef(const PPRef& def) {
    if (verboseLevel == 6 || verboseLevel == 5 || verboseLevel == 4 || verboseLevel == 3)
      println(u"Defs: containsKey: " + def->image + u" = " + bool_text(sh_.defs.containsKey(def->image)));
    PPRef pt = sh_.defs.get(def->image);
    if (pt && !pt->image.empty()) {
      const jstring expanded = sh_.defs.expand(pt->image, false);
      pt = pp_copy(pt);
      pt->image = expanded;
    } else {
      pt = def;
    }
    return pt;
  }

  void setDef(const PPRef& def) {
    if (verboseLevel == 3 || verboseLevel == 6) println(curFileStackTop() + u"'" + jdec(def->beginLine) + u": Defining: " + def->image);
    if (emitExecSwitch) sh_.defs.put(def->image, pp_str(jstring()));
  }

  void setDef(const PPRef& key, const PPRef& val) {
    if (verboseLevel == 4 || verboseLevel == 6)
      println(curFileStackTop() + u"'" + jdec(key->beginLine) + u": Defining text: " + key->image + u" = " + val->image);
    if (emitExecSwitch) {
      val->image = jlang::trim(val->image);
      val->path = curFileStackTop();
      sh_.defs.put(key->image, val);
    }
  }

  void print_args(const std::vector<PPRef>& val) {
    for (std::size_t i = 0; i < val.size(); i++) {
      if (i == 0) {
        print(val[i]->image);
      } else if (i < val.size() - 1) {
        print(u"," + val[i]->image);
      } else {
        println(u"," + val[i]->image + u")");
      }
    }
  }

  void setArg(const PPRef& key, const std::vector<PPRef>& val) {
    if (verboseLevel == 4 || verboseLevel == 6) {
      print(curFileStackTop() + u"'" + jdec(key->beginLine) + u": Defining text: " + key->image + u" (");
      print_args(val);
    }
    if (emitExecSwitch) sh_.defs.putArg(key->image, val);
  }

  void setMacro(const PPRef& key, const std::vector<PPRef>* marg, const PPRef& val) {
    if (verboseLevel == 5 || verboseLevel == 6)
      println(curFileStackTop() + u"'" + jdec(key->beginLine) + u": Defining text: " + key->image + u" = " + val->image);
    if (emitExecSwitch) setDef(key, val);
    if (verboseLevel == 5 || verboseLevel == 6) {
      println(u"\t" + curFileStackTop() + u"'" + jdec(key->beginLine) + u": Defining text: " + key->image + u" (");
      if (marg != nullptr) print_args(*marg);
    }
    if (emitExecSwitch && marg != nullptr) setArg(key, *marg);
  }

  void UnDefine(const PPRef& def) {
    if (isArg(def)) Forget(def);
    if (isDef(def) && emitExecSwitch) sh_.defs.remove(def->image);
  }

  void Forget(const PPRef& val) {
    if (emitExecSwitch) sh_.defs.removeArg(val->image);
  }

  void localPlace(const PPRef& inc, bool xsym) {
    const jstring def = inc->image;
    const jstring srcPath = u"./";
    FileStream fis;
    std::optional<JFile> incFile;
    try {
      incFile.emplace(&sh_.cwd, srcPath + def);
      if (incFile->exists()) {
        fis = incFile->open();
      } else {
        incFile.emplace(&sh_.cwd, srcPath + jlang::to_lower(def));
        if (incFile->exists()) fis = incFile->open();
      }
    } catch (const FileNotFound& fene) {
      addParseMessage(incFile->getName(), fene.message);
    }
    if (!fis) {
      standardPlace(inc, xsym);
    } else {
      if (verboseLevel == 2) print(u"Line " + jdec(inc->beginLine) + u": " + curFileStackTop() + u" => ");
      swapFileStreams(*incFile, std::move(*fis));
    }
  }

  void swapFileStreams(const JFile& incFile, std::string fis) {
    const jstring fullPath = incFile.getAbsolutePath();
    if (verboseLevel == 2) {
      print(fullPath + u"\n");
    } else if (verboseLevel == 1) {
      println(u"Parsing stream " + fullPath + u" ... ");
    }
    if (sh_.files.insert(fullPath).second) {
      jstring pad;
      for (std::size_t i = 0; i < sh_.fileStack.size(); ++i) pad += u"   ";
      addParseMessage(std::nullopt, u"    " + pad + fullPath);
    }
    try {
      std::ptrdiff_t pos = -1;
      int count = 0;
      do {
        // fileStack.indexOf(fullPath, pos + 1)
        std::ptrdiff_t found = -1;
        for (auto k = static_cast<std::size_t>(pos + 1); k < sh_.fileStack.size(); ++k) {
          if (sh_.fileStack[k] == fullPath) {
            found = static_cast<std::ptrdiff_t>(k);
            break;
          }
        }
        pos = found;
        if (pos >= 0) count++;
        if (count > 5) {
          addParseMessage(fullPath, u"Error: Possible infinite inclusion recursion detected: \n" + string_list(sh_.fileStack));
          return;
        }
      } while (pos != -1);
      sh_.alreadyDone[fullPath] += 1;
      sh_.fileStack.push_back(fullPath);
      PreProcessor parser(*this);
      parser.ReInit(fis);
      parser.Input();
      sh_.fileStack.pop_back();
    } catch (const ParseException& e) {
      addParseMessage(incFile.getName(), u"ERROR parsing Included File: " + e.text());
      throw;
    } catch (const TokenMgrError& e) {
      addParseMessage(incFile.getName(), u"ERROR parsing Included File: " + e.message);
      throw;
    }
  }

  static jstring string_list(const std::vector<jstring>& v) {
    jstring out = u"[";
    for (std::size_t i = 0; i < v.size(); ++i) {
      if (i != 0) out += u", ";
      out += v[i];
    }
    return out + u"]";
  }

  void standardPlace(const PPRef& inc, bool xsym) { includeFile(inc, xsym); }

  bool isNDef(const PPRef& def) {
    if (verboseLevel == 6) print(u"Line " + jdec(def->beginLine) + u": " + curFileStackTop() + u" Check isNDef " + def->image);
    if (!sh_.defs.containsKey(def->image)) {
      if (verboseLevel == 6) println(u"True");
      return true;
    }
    if (verboseLevel == 6) println(u"False");
    return false;
  }

  bool isDef(const PPRef& def) {
    if (verboseLevel == 6) print(u"Line " + jdec(def->beginLine) + u": " + curFileStackTop() + u" Check isDef " + def->image);
    if (sh_.defs.containsKey(def->image)) {
      if (verboseLevel == 6) println(u"True");
      return true;
    }
    if (verboseLevel == 6) println(u"False");
    return false;
  }

  bool isArg(const PPRef& arg) {
    if (verboseLevel == 6) print(u"Line " + jdec(arg->beginLine) + u": " + curFileStackTop() + u" Check isArg " + arg->image);
    if (sh_.defs.isArg(arg->image)) {
      if (verboseLevel == 6) println(u"True");
      return true;
    }
    if (verboseLevel == 6) println(u"False");
    return false;
  }

  /// bufAppendWithComment(buf, u, previous, commentNL); previous by its image, none for null.
  void bufAppendWithComment(const PPRef& buf, const jstring& uimage, const std::optional<jstring>& previous, bool commentNL) {
    jstring str = uimage;
    if (!emitExecSwitch) {
      if (commentNL) str = jlang::replace(str, u"\n", u"\n///- ");
      if (!previous || previous->empty()) str = u"///- " + str;
    }
    append(buf, str, emitExecSwitch);
  }

  void includeFile(const PPRef& inc, bool xsym) {
    const jstring ft = inc->image;
    jstring fn = jlang::trim(ft);
    if (fn.starts_with(u"\"") && jlang::index_of(fn, u'"', 1) > 0) fn = jlang::substring(fn, 1, jlang::index_of(fn, u'"', 1));
    if (fn.starts_with(u"<") && jlang::index_of(fn, u'>', 1) > 0) fn = jlang::substring(fn, 1, jlang::index_of(fn, u'>', 1));
    FileStream fis;
    std::optional<JFile> iFile;
    for (const auto& dir : sh_.pathList) {
      iFile = getFile(dir, fn, xsym);
      if (iFile && iFile->getAbsolutePath() == sh_.fileStack.back()) continue;
      fis = getFIS(iFile);
      if (fis) break;
    }
    if (!fis) {
      iFile.emplace(&sh_.cwd, sh_.fileStack.back());
      iFile = getFile(iFile->getParent(), fn, xsym);
      fis = getFIS(iFile);
    }
    if (!fis) {
      addParseMessage(std::nullopt, u"WARNING: No path to #include " + ft + u"    Assuming not needed!" + u"\nUse -I option");
      addParseMessage(std::nullopt, u"    Current Include Path: ");
      for (const auto& element : sh_.fileStack) addParseMessage(std::nullopt, u"     :   " + element);
    } else {
      if (verboseLevel == 2) print(u"Line " + jdec(inc->beginLine) + u": " + curFileStackTop() + u" => ");
      swapFileStreams(*iFile, std::move(*fis));
      if (verboseLevel == 1) addParseMessage(std::nullopt, u"Include depth " + jdec(static_cast<std::int64_t>(sh_.fileStack.size())) + u": Done!");
    }
  }

  std::optional<JFile> getFile(const std::optional<jstring>& parent, const jstring& filename, bool possibleXsym = true) {
    if (auto f = findFile(parent, filename, possibleXsym)) return f;
    if (auto f = findFile(parent, jlang::to_lower(filename), possibleXsym)) return f;
    if (!parent) throw jlang::RuntimeException{u"null"};  // parent.toLowerCase(): NullPointerException
    if (auto f = findFile(jlang::to_lower(*parent), jlang::to_lower(filename), possibleXsym)) return f;
    return findFile(jlang::to_upper(*parent), jlang::to_upper(filename), possibleXsym);
  }

  std::optional<JFile> findFile(const std::optional<jstring>& parent, const jstring& filename, bool possibleXsym) {
    const jstring parentText = parent.value_or(u"null");  // string concatenation of null
    std::optional<JFile> iFile = JFile(&sh_.cwd, parentText + u"/" + filename);
    if (iFile->exists()) return iFile;
    JFile sameiFile(&sh_.cwd, parentText + u"/" + JFile(&sh_.cwd, filename).getName());
    if (sameiFile.exists()) return sameiFile;
    if (!parent) throw jlang::RuntimeException{u"null"};  // new File(null): NullPointerException
    JFile folder(&sh_.cwd, *parent);
    if (folder.isDirectory()) {
      for (const auto& file : folder.listFiles()) {
        if (file.isFile() && jlang::compare_to_ignore_case(filename, file.getName()) == 0) return file;
      }
    }
    if (possibleXsym) {
      jstring child;
      while (iFile && iFile->getParent()) {
        if (child.empty()) {
          child = iFile->getName();
        } else {
          child = iFile->getName() + u"/" + child;
        }
        iFile = iFile->getParentFile();
        if (!iFile->exists()) {
          JFile frameFile(&sh_.cwd, iFile->getAbsolutePath() + u".framework/" + iFile->getName());
          if (!frameFile.exists()) continue;
          iFile = frameFile;
        }
        if (!iFile->isFile()) {
          if (iFile->getName() == u"..") return getFile(iFile->getParent(), child);
          return std::nullopt;
        }
        FileStream fis = getFIS(iFile);
        if (!fis) return std::nullopt;
        // BufferedReader.readLine over the file.
        const jstring text = java_decode_utf8(*fis);
        std::vector<jstring> lines;
        std::size_t at = 0;
        while (at < text.size()) {
          std::size_t e = at;
          while (e < text.size() && text[e] != u'\n' && text[e] != u'\r') ++e;
          lines.emplace_back(text.substr(at, e - at));
          if (e < text.size() && text[e] == u'\r' && e + 1 < text.size() && text[e + 1] == u'\n') ++e;
          at = e + 1;
        }
        if (lines.empty() || lines[0] != u"XSym") {
          if (auto subFile = getFile(iFile->getParent().value_or(u"null") + u"/Headers", child, true)) return subFile;
          return getFile(iFile->getParent(), child, true);
        }
        if (lines.size() < 4) throw jlang::RuntimeException{u"null"};  // nPath.length() on null
        const jstring& nPath = lines[3];
        if (nPath.empty()) return std::nullopt;
        const JFile linked(&sh_.cwd, iFile->getParent().value_or(u"null") + u"/" + nPath + u"/" + child);
        return getFile(linked.getParent(), linked.getName(), true);
      }
    }
    return std::nullopt;
  }

  FileStream getFIS(const std::optional<JFile>& iFile) {
    if (!iFile) return std::nullopt;
    try {
      if (iFile->exists()) return iFile->open();
      const JFile lowerFile(&sh_.cwd, iFile->getParent(), jlang::to_lower(iFile->getName()));
      if (lowerFile.exists()) return lowerFile.open();
    } catch (const FileNotFound& fene) {
      addParseMessage(std::nullopt, fene.message + u" " + iFile->path());
    }
    return std::nullopt;
  }

  void printCommentedLines(bool emitSwitch, const jstring& line, const std::optional<jstring>& state) {
    jstring buf = u"///";
    buf += emitSwitch ? u"+ " : u"- ";
    buf += line;
    if (emitSwitch && state) buf += u" ===" + *state;
    buf += u"\n";
    print(buf);
  }

  void print(jview text) { sh_.out.print(text); }
  void println(const jstring& text) { sh_.out.print(u" " + text + u"\n"); }

  int getopt(const std::vector<jstring>& args) {
    const auto argc = static_cast<int>(args.size());
    int i = 0;
    for (i = 0; i < argc; i++) {
      const jstring& argString = args[static_cast<std::size_t>(i)];
      if (argString.empty()) throw jlang::RuntimeException{u"index 0"};  // charAt(0)
      if (argString[0] != u'-') return i;
      jstring optValue;
      if (argString.size() > 2) {
        optValue = argString.substr(2);
      } else if (i < argc - 1) {
        optValue = args[static_cast<std::size_t>(++i)];
      }
      if (argString.size() < 2) throw jlang::RuntimeException{u"index 1"};  // charAt(1)
      switch (argString[1]) {
        case u'I': addIncludePath(optValue); continue;
        case u'D': {
          // StringTokenizer(optValue, "="): the first two runs between '='s.
          std::vector<jstring> parms;
          for (std::size_t p = 0; p < optValue.size();) {
            while (p < optValue.size() && optValue[p] == u'=') ++p;
            if (p >= optValue.size()) break;
            std::size_t e = p;
            while (e < optValue.size() && optValue[e] != u'=') ++e;
            parms.push_back(optValue.substr(p, e - p));
            p = e;
          }
          if (!parms.empty()) {
            const jstring key = parms[0];
            const jstring val = parms.size() > 1 ? parms[1] : jstring();
            if (verboseLevel == 3 || verboseLevel == 6) addParseMessage(std::nullopt, u"Predefining " + key + u" to " + val);
            auto ppk = pp_from(ITEM, key, 0);
            auto ppv = pp_from(getNumericType(val), val, 0);
            setDef(ppk, ppv);
            if (verboseLevel == 3 || verboseLevel == 6)
              addParseMessage(std::nullopt, u"Defs: containsKey: " + key + u" = " + bool_text(sh_.defs.containsKey(key)) + u" " +
                                                jdec(static_cast<std::int64_t>(sh_.defs.size())));
          } else {
            if (verboseLevel == 3 || verboseLevel == 6) addParseMessage(std::nullopt, u"Predefining " + optValue);
            // new PPToken(k) before k.kind is set: kind 0.
            setDef(pp_from(0, argString.substr(2), 0));
          }
          continue;
        }
        case u'U': sh_.defs.remove(optValue); continue;
        case u'v': {
          const auto v = jlang::parse_int(optValue);
          if (!v) {
            addParseMessage(std::nullopt, u"Verbose Level Error: For input string: \"" + optValue + u"\"");
            throw ParseException(u"Bad verbosity level " + optValue);
          }
          verboseLevel = *v;
          continue;
        }
        case u'O':
          if (!sh_.out.redirect(JFile(&sh_.cwd, optValue).os_path())) {
            addParseMessage(std::nullopt, u"Couldn't create file " + optValue);
            throw ParseException(u"Couldn't create file " + optValue);
          }
          continue;
        default:
          addParseMessage(std::nullopt, u"Unknown option: " + argString);
          throw ParseException(u"Unknown option: " + argString);
      }
    }
    return i;
  }

  void addIncludePath(const jstring& path) { sh_.pathList.push_back(path); }

 public:
  static int getNumericType(jview val0) {
    if (jlang::parse_double(val0)) return FP_NUMERIC;
    jstring val(val0);
    if (val.ends_with(u"L") || val.ends_with(u"l") || val.ends_with(u"U")) val.resize(val.size() - 1);
    const bool ok = (val.starts_with(u"0x") || val.starts_with(u"0X")) ? jlang::parse_int(jview(val).substr(2), 16).has_value()
                                                                        : jlang::parse_int(val).has_value();
    return ok ? NUMERIC : ITEM;
  }

 private:
  double getDoubleValue(jview val) {
    if (const auto d = jlang::parse_double(val)) return *d;
    return getLongValue(val).double_value();
  }

  /// NumberFormatException, with its message.
  struct NumberFormat {
    jstring message;
  };
  jlang::BigInteger getLongValue(jview s) {
    jstring str(s);
    if (str.ends_with(u"L") || str.ends_with(u"l") || str.ends_with(u"U")) {
      str.resize(str.size() - 1);
      return getLongValue(str);
    }
    if (str.starts_with(u"--")) str = str.substr(2);
    std::optional<jlang::BigInteger> v;
    if (str.starts_with(u"0x") || str.starts_with(u"0X")) {
      v = jlang::BigInteger::parse(jview(str).substr(2), 16);
    } else {
      v = jlang::BigInteger::parse(str, 10);
    }
    if (!v) throw NumberFormat{u"Couldn't parse number: '" + str + u"'"};
    return *v;
  }

  /// getCharacterValue: the char of a character literal; StringIndexOutOfBounds as an exception.
  struct OutOfBounds {};
  static char16_t getCharacterValue(jview s) {
    jstring charStr(s);
    if (charStr.empty()) throw OutOfBounds{};
    if (charStr[0] == u'L') charStr = charStr.substr(1);
    if (charStr.size() < 2) throw OutOfBounds{};
    charStr = charStr.substr(1, charStr.size() - 2);
    charStr = convertEscapeSequences(charStr);
    if (charStr.empty()) throw OutOfBounds{};
    return charStr[0];
  }

  /// StringUtilities.convertEscapeSequences.
  static jstring convertEscapeSequences(jview s) {
    jstring out;
    for (std::size_t i = 0; i < s.size(); ++i) {
      const char16_t c = s[i];
      if (c != u'\\' || i + 1 >= s.size()) {
        out.push_back(c);
        continue;
      }
      const char16_t n = s[i + 1];
      auto hex = [&](std::size_t len) -> bool {
        if (i + 2 + len > s.size()) return false;
        const auto v = jlang::parse_int(s.substr(i + 2, len), 16);
        if (!v || s[i + 2] == u'-' || s[i + 2] == u'+') return false;
        out.push_back(static_cast<char16_t>(*v));
        i += 1 + len;
        return true;
      };
      switch (n) {
        case u'n': out.push_back(u'\n'); ++i; break;
        case u't': out.push_back(u'\t'); ++i; break;
        case u'b': out.push_back(u'\b'); ++i; break;
        case u'r': out.push_back(u'\r'); ++i; break;
        case u'f': out.push_back(u'\f'); ++i; break;
        case u'\\': out.push_back(u'\\'); ++i; break;
        case u'\'': out.push_back(u'\''); ++i; break;
        case u'"': out.push_back(u'"'); ++i; break;
        case u'0': out.push_back(0); ++i; break;
        case u'x':
          if (!hex(2)) out.push_back(c);
          break;
        case u'u':
          if (!hex(4)) out.push_back(c);
          break;
        case u'U':
          if (i + 10 <= s.size()) {
            const auto v = jlang::parse_long(s.substr(i + 2, 8), 16);
            if (v && *v >= 0 && *v <= 0x10ffff) {
              if (*v >= 0x10000) {
                const auto cp = static_cast<std::uint32_t>(*v) - 0x10000;
                out.push_back(static_cast<char16_t>(0xd800 + (cp >> 10)));
                out.push_back(static_cast<char16_t>(0xdc00 + (cp & 0x3ff)));
              } else {
                out.push_back(static_cast<char16_t>(*v));
              }
              i += 9;
              break;
            }
          }
          out.push_back(c);
          break;
        default: out.push_back(c); break;
      }
    }
    return out;
  }

  void addParseMessage(const std::optional<jstring>& filename, const jstring& message) {
    if (filename) sh_.parseMessages += u"   In file " + *filename + u"\n";
    sh_.parseMessages += message + u"\n";
  }

  // ---- PPToken's methods (an inner class: they use this preprocessor's state)

  void append(const PPRef& t, const jstring& str, bool expand) {
    if (!t->image.empty()) {  // image != null & image.length() > 0; a null image throws there
      t->appendList.push_back(t->image);
      t->expandList.push_back(true);
      t->image.clear();
      t->imageNull = true;
    }
    if (!t->appendList.empty() && (jlang::strip(str).empty() || expand == t->expandList.back())) {
      t->appendList.back() += str;
      return;
    }
    t->appendList.push_back(str);
    t->expandList.push_back(expand);
  }

  /// emit(expand): the token's text, macros expanded where it was emitted expanded, printed.
  void emit(const PPRef& t, bool expand) {
    // image is null once append moved it: "null" + ... as Java's += makes it.
    const bool was_null = std::exchange(t->imageNull, false);
    if (expand && t->appendList.empty()) {
      t->image = sh_.defs.expand(t->image, true);
    } else {
      jstring img = was_null ? jstring(u"null") : t->image;
      std::size_t cnt = 0;
      for (const auto& s : t->appendList) {
        if (expand && t->expandList[cnt++]) {
          img += sh_.defs.expand(s, true);
        } else {
          img += s;
        }
      }
      t->image = std::move(img);
    }
    if (t->image.size() == 1 && t->image.starts_with(u"\n")) t->image = !emitExecSwitch ? u"///-\n" : u"\n";
    print(t->image);
  }

  /// join(): line continuations as spaces.
  static void join(const PPRef& t) {
    const jstring& image = t->image;
    jstring buf = image;
    auto pos = static_cast<std::ptrdiff_t>(image.size());
    while (pos > 0) {
      pos = jlang::last_index_of(image, u"\\\n", pos);
      if (pos >= 0) {
        buf.replace(static_cast<std::size_t>(pos), 2, u" ");
        pos--;
        continue;
      }
      pos = jlang::last_index_of(image, u"\\\r\n", pos);
      if (pos >= 0) {
        buf.replace(static_cast<std::size_t>(pos), 3, u" ");
        pos--;
        continue;
      }
      pos = jlang::last_index_of(image, u"\\\r", pos);
      if (pos >= 0) {
        buf.replace(static_cast<std::size_t>(pos), 2, u" ");
        pos--;
        continue;
      }
    }
    t->image = buf;
  }

  void fixupNumericValue(const PPRef& val) {
    const auto opos = jlang::index_of(val->image, u'(');
    if (opos >= 0) {
      const auto cpos = jlang::last_index_of(val->image, u')');
      if (cpos >= 0 && cpos != opos + 1) {
        if (cpos - 1 < opos + 1) throw jlang::RuntimeException{u"substring"};  // StringIndexOutOfBounds
        val->image = jlang::trim(jlang::substring(val->image, opos + 1, cpos - 1));
      }
    }
    val->image = sh_.defs.expand(val->image, true);
    val->kind = getNumericType(val->image);
  }

  int compareToZero(const PPRef& t) {
    try {
      switch (t->kind) {
        case FP_NUMERIC:
        case FP_LITERAL: {
          const auto d = jlang::parse_double(t->image);
          if (!d) throw NumberFormat{double_error(t->image)};
          t->comparison = jlang::double_compare(*d, 0.0);
          break;
        }
        case INTEGER_LITERAL:
        case NUMERIC: t->comparison = getLongValue(t->image).signum(); break;
        case CHAR_NUMERIC:
        case CHAR_LITERAL: t->comparison = getCharacterValue(t->image) > 0 ? 1 : 0; break;
        case ITEM:
        case MANIFEST:
        case VALUES:
          if (isDef(t)) (void)getDef(t);
          break;
        default: addParseMessage(std::nullopt, u"Cannot compareToZero Token: " + t->image + u" kind " + jdec(t->kind)); break;
      }
    } catch (const NumberFormat& e) {
      addParseMessage(std::nullopt, u"CMP2Zero:Numeric Conversion Error: " + e.message);
    } catch (const jlang::RuntimeException& e) {
      addParseMessage(std::nullopt, u"CMP2Zero:Numeric Conversion Error: " + e.message);
    } catch (const OutOfBounds&) {
      addParseMessage(std::nullopt, u"CMP2Zero:Numeric Conversion Error: " + out_of_bounds_message(t->image));
    }
    return t->comparison;
  }

  /// new Double(s)'s NumberFormatException message.
  static jstring double_error(jview image) {
    const jstring t = jlang::trim(image);
    return t.empty() ? jstring(u"empty String") : u"For input string: \"" + t + u"\"";
  }
  static jstring out_of_bounds_message(jview image) { return u"index out of range: " + jstring(image); }

  /// compareTo(that); the Java catches inside are kept, their messages commented out there too.
  int compareTo(const PPRef& self, const PPRef& that) {
    std::optional<double> thisFP = 0.0;
    std::optional<double> thatFP = 0.0;
    std::optional<jstring> thisVal;
    std::optional<jstring> thatVal;
    try {
      switch (self->kind) {
        case FP_NUMERIC:
        case FP_LITERAL: {
          thisFP = jlang::parse_double(self->image);
          if (!thisFP) throw NumberFormat{double_error(u"")};
          break;
        }
        case NUMERIC:
        case INTEGER_LITERAL: thisFP = getLongValue(self->image).double_value(); break;
        case CHAR_NUMERIC:
        case CHAR_LITERAL: thisFP = static_cast<double>(getCharacterValue(self->image)); break;
        default: {
          PPRef replVal = getDef(self);
          if (!replVal) replVal = pp_copy(self);
          thisVal = replVal->image;
          fixupNumericValue(replVal);
          thisFP = getDoubleValue(replVal->image);
        }
      }
    } catch (...) {
      thisFP.reset();
    }
    try {
      switch (that->kind) {
        case FP_NUMERIC:
        case FP_LITERAL: {
          thatFP = jlang::parse_double(that->image);
          if (!thatFP) throw NumberFormat{double_error(u"")};
          break;
        }
        case NUMERIC:
        case INTEGER_LITERAL: thatFP = getLongValue(that->image).double_value(); break;
        case CHAR_NUMERIC:
        case CHAR_LITERAL:
          // As Java has it: this token's character, into thisFP.
          thisFP = static_cast<double>(getCharacterValue(self->image));
          break;
        default: {
          PPRef replVal = getDef(that);
          if (!replVal) replVal = pp_copy(that);
          thatVal = replVal->image;
          fixupNumericValue(replVal);
          thatFP = getDoubleValue(replVal->image);
        }
      }
    } catch (...) {
      thatFP.reset();
    }
    if (self->image == that->image) return 0;
    if (thatVal && self->image == *thatVal) return 0;
    if (thisVal && *thisVal == that->image) return 0;
    if (thisVal && thatVal && *thisVal == *thatVal) return 0;
    if (thisFP && thatFP) {
      self->comparison = jlang::double_compare(*thisFP, *thatFP);
    } else if (thisFP && !thatFP) {
      self->comparison = 1;
    } else if (!thisFP && thatFP) {
      self->comparison = -1;
    } else if (thisVal && thatVal) {
      self->comparison = jlang::compare_to(*thisVal, *thatVal);
    }
    return self->comparison;
  }

  PPRef computeBinary(const PPRef& self, const TokenRef& op, const PPRef& val2) {
    jlang::BigInteger tvalue;
    jlang::BigInteger result;
    jlang::BigInteger vvalue;
    try {
      tvalue = getLongValue(getDef(self)->image);
      vvalue = getLongValue(getDef(val2)->image);
    } catch (const NumberFormat&) {
    } catch (const jlang::RuntimeException&) {
    }
    switch (op->kind) {
      case MINUS: result = tvalue.subtract(vvalue); break;
      case PLUS: result = tvalue.add(vvalue); break;
      case TIMES: result = tvalue.multiply(vvalue); break;
      case AND: result = tvalue.and_(vvalue); break;
      case OR: result = tvalue.or_(vvalue); break;
      case RSH: result = tvalue.shift_right(vvalue.int_value()); break;
      case LSH: result = tvalue.shift_left(vvalue.int_value()); break;
      default: break;
    }
    auto t = pp_str(result.to_string());
    t->kind = NUMERIC;
    setTruth(t, !result.is_zero());
    return t;
  }

  PPRef computeUnary(const PPRef& self, const TokenRef& op) {
    jlang::BigInteger tvalue;
    jlang::BigInteger result;
    try {
      tvalue = getLongValue(getDef(self)->image);
    } catch (const NumberFormat&) {
    } catch (const jlang::RuntimeException&) {
    }
    switch (op->kind) {
      case MINUS: result = tvalue.negate(); break;
      case NOT: result = tvalue.is_zero() ? jlang::BigInteger() : jlang::BigInteger::of(1); break;
      default: break;
    }
    auto t = pp_str(result.to_string());
    t->kind = NUMERIC;
    setTruth(t, !result.is_zero());
    return t;
  }

  /// Stack.toString of the conditions: their images.
  jstring execStackText() const { return list_text(sh_.execStack); }

  PPRef popExec() {
    PPRef e = sh_.execStack.back();
    sh_.execStack.pop_back();
    return e;
  }

  // ---- The productions

  void Input() {
    const std::size_t conditionDepth = sh_.execStack.size();
    auto ppt = pp_str(u"\n#line 1: \"" + curFileStackTop() + u"\"\n");
    emit(ppt, false);
    for (;;) {
      switch (ntk()) {
        case 0: case EOLCMNTNL: case OUTER_TEXT: case NEWLINE: case OTHER_TEXT: case QUOTED_TEXT: case IF: case ELIF:
        case ELSE: case ENDIF: case IFDEFED: case IFNDEFED: case NUMERIC: case DIRLINE: case XSYMLINKPATH: case INCLINE:
        case MACEXPPATH: case STANDARD: case RELATIVE: case PRAGMA_EXPRN: case PRAGLINE: case IFDLINE: case IFNDLINE:
        case ERROR_EXPRN: case ERRLINE: case WARNING_EXPRN: case INFO_EXPRN: case CONSTITUENT: case UNDLINE: case MANIFEST:
        case CONLINE: case LINLINE: case LINEINFO:
          break;
        default:
          jj_la1[0] = jj_gen;
          goto label_1;
      }
      {
        const PPRef b = TranslationUnit();
        if (!getTruth(b)) break;
      }
    }
  label_1:
    if (conditionDepth != sh_.execStack.size()) {
      addParseMessage(std::nullopt, u"Imbalance in sequence/nesting of compile-time conditions/logic in input file " + curFileStackTop());
      addParseMessage(std::nullopt, u"              " + execStackText());
      while (conditionDepth != sh_.execStack.size() && !sh_.execStack.empty()) emitExecSwitch = popExec()->emitExecSave;
    }
  }

  PPRef TranslationUnit() {
    PPRef b;
    for (;;) {
      b = Group();
      if (!getTruth(b)) break;
      if (!jj_2_1(2)) break;
    }
    return b;
  }

  void NoMas() { jj_consume_token(0); }

  PPRef Group() {
    PPRef b;
    if (jj_2_3(2)) {
      b = GroupPart();
      return b;
    }
    switch (ntk()) {
      case IF: case ELIF: case ELSE: case ENDIF: case IFDEFED: case IFNDEFED:
        for (;;) {
          b = IFSection();
          if (!getTruth(b)) return b;
          if (!jj_2_2(2)) break;
        }
        return b;
      default:
        jj_la1[1] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
  }

  /// Each line of text, each directive and as the lookahead looks at tokens: where the
  /// preprocessor is, and Cancel.
  void monitor_tick() {
    sh_.tick.tick([&] {
      ParseProgress at;
      at.stage = ParseProgress::Stage::Preprocessing;
      at.file = jlang::to_utf8(curFileStackTop());
      at.line = jj_input_stream ? jj_input_stream->current_line() : 0;
      return at;
    });
  }

  PPRef GroupPart() {
    monitor_tick();
    PPRef t;
    PPRef u = pp_str(jstring());
    switch (ntk()) {
      case EOLCMNTNL: case OUTER_TEXT: case NEWLINE: case OTHER_TEXT: case QUOTED_TEXT: case DIRLINE: case INCLINE:
      case PRAGLINE: case IFDLINE: case IFNDLINE: case ERRLINE: case UNDLINE: case CONLINE: case LINLINE:
        for (;;) {
          monitor_tick();
          t = Text();
          emit(t, emitExecSwitch);
          t->image.clear();
          t->imageNull = false;
          u->image.clear();
          if (!jj_2_4(2)) break;
        }
        setTruth(t, true);
        return t;
      default:
        jj_la1[2] = jj_gen;
        if (jj_2_6(3)) {
          // A loop whose body returns: one IFSection.
          t = IFSection();
          return t;
        }
        switch (ntk()) {
          case 0: case NUMERIC: case XSYMLINKPATH: case MACEXPPATH: case STANDARD: case RELATIVE: case PRAGMA_EXPRN:
          case ERROR_EXPRN: case WARNING_EXPRN: case INFO_EXPRN: case CONSTITUENT: case MANIFEST: case LINEINFO:
            t = ControlLine();
            return t;
          default:
            jj_la1[3] = jj_gen;
            jj_consume_token(-1);
            throw ParseException();
        }
    }
  }

  PPRef ControlLine() {
    auto t = pp_str(jstring());
    switch (ntk()) {
      case NUMERIC: case XSYMLINKPATH: case MACEXPPATH: case STANDARD: case RELATIVE: case PRAGMA_EXPRN: case ERROR_EXPRN:
      case WARNING_EXPRN: case INFO_EXPRN: case CONSTITUENT: case MANIFEST: case LINEINFO:
        if (jj_2_7(2)) {
          Define();
        } else {
          switch (ntk()) {
            case XSYMLINKPATH: case MACEXPPATH: case STANDARD: case RELATIVE: Include(); break;
            case CONSTITUENT: UnDef(); break;
            case PRAGMA_EXPRN: Pragma(); break;
            case ERROR_EXPRN: Error(); break;
            case WARNING_EXPRN: Warning(); break;
            case INFO_EXPRN: Info(); break;
            case NUMERIC: case LINEINFO: LineInfo(); break;
            default:
              jj_la1[4] = jj_gen;
              jj_consume_token(-1);
              throw ParseException();
          }
        }
        setTruth(t, true);
        return t;
      case 0:
        NoMas();
        setTruth(t, false);
        return t;
      default:
        jj_la1[5] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
  }

  PPRef IFSection() {
    (void)IFGroup();
    PPRef group = GroupPart();
    return group;
  }

  void verbose_if(const jstring& what, const PPRef& t) {
    if (verboseLevel == 6 || verboseLevel == 7) {
      println(u"[" + jdec(static_cast<std::int64_t>(sh_.execStack.size())) + u"]" + what + bool_text(getTruth(t)) + u" : " +
              bool_text(emitExecSwitch));
    }
  }

  PPRef IFGroup() {
    PPRef t;
    PPRef e;
    PPRef olde;
    switch (ntk()) {
      case IF:
        e = If();
        t = IfCondition();
        e->emitExecSave = emitExecSwitch;
        setTruth(e, getTruth(t));
        sh_.execStack.push_back(e);
        printCommentedLines(emitExecSwitch, u"#if " + t->image, bool_text(getTruth(t)));
        if (emitExecSwitch) emitExecSwitch = getTruth(e);
        verbose_if(u"If ", t);
        break;
      case ELIF:
        e = ElIf();
        t = ElseIfCondition();
        setTruth(e, getTruth(t));
        if (sh_.execStack.empty()) {
          addParseMessage(std::nullopt, curFileStackTop() + u"'" + jdec(t->beginLine) + u"Unbalanced IF directive detected");
          throw ParseException(curFileStackTop() + u"'" + jdec(t->beginLine) + u"Unbalanced IF directive detected");
        }
        olde = popExec();
        emitExecSwitch = olde->emitExecSave;
        printCommentedLines(emitExecSwitch, u"#elif " + t->image, bool_text(getTruth(t)));
        e->emitExecSave = emitExecSwitch;
        if (!getTruth(olde) && emitExecSwitch) {
          emitExecSwitch = getTruth(e);
        } else {
          emitExecSwitch = false;
        }
        if (getTruth(olde)) setTruth(e, true);
        sh_.execStack.push_back(e);
        verbose_if(u"ElIf ", t);
        break;
      case IFDEFED:
        e = IfDef();
        t = IfDefExpr();
        t->emitExecSave = emitExecSwitch;
        sh_.execStack.push_back(t);
        printCommentedLines(emitExecSwitch, u"#ifdef " + t->image, bool_text(getTruth(t)));
        if (emitExecSwitch) emitExecSwitch = getTruth(t);
        verbose_if(u"IfDef ", t);
        break;
      case IFNDEFED:
        e = IfNDef();
        t = IfNDefExpr();
        t->emitExecSave = emitExecSwitch;
        sh_.execStack.push_back(t);
        printCommentedLines(emitExecSwitch, u"#ifndef " + t->image, bool_text(getTruth(t)));
        if (emitExecSwitch) emitExecSwitch = getTruth(t);
        verbose_if(u"IfNDef ", t);
        break;
      case ELSE:
        t = Else();
        if (sh_.execStack.empty()) {
          addParseMessage(std::nullopt, curFileStackTop() + u"'" + jdec(t->beginLine) + u"Unbalanced ELSE directive detected");
          throw ParseException(curFileStackTop() + u"'" + jdec(t->beginLine) + u"Unbalanced IF directive detected");
        }
        olde = popExec();
        emitExecSwitch = olde->emitExecSave;
        printCommentedLines(emitExecSwitch, u"#else", bool_text(getTruth(t)));
        t->emitExecSave = emitExecSwitch;
        if (emitExecSwitch && getTruth(olde)) emitExecSwitch = false;
        sh_.execStack.push_back(t);
        if (verboseLevel == 6 || verboseLevel == 7) {
          println(u"[" + jdec(static_cast<std::int64_t>(sh_.execStack.size())) + u"]" + curFileStackTop() + u"'" + jdec(t->beginLine) +
                  u": Else now " + bool_text(getTruth(t)) + u" : " + bool_text(emitExecSwitch));
        }
        break;
      case ENDIF: {
        t = EndIf();
        if (sh_.execStack.empty()) {
          addParseMessage(std::nullopt, curFileStackTop() + u"'" + jdec(t->beginLine) + u"Unbalanced ENDIF directive detected");
          throw ParseException(curFileStackTop() + u"'" + jdec(t->beginLine) + u"Unbalanced IF directive detected");
        }
        olde = popExec();
        const bool newExecSwitch = olde->emitExecSave;
        printCommentedLines(newExecSwitch, u"#endif", bool_text(emitExecSwitch));
        emitExecSwitch = newExecSwitch;
        if (verboseLevel == 6 || verboseLevel == 7) {
          println(u"[" + jdec(static_cast<std::int64_t>(sh_.execStack.size())) + u"]" + curFileStackTop() + u"'" + jdec(t->beginLine) +
                  u": Endif " + u" : " + bool_text(emitExecSwitch));
        }
        break;
      }
      default:
        jj_la1[6] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
    return t;
  }

  PPRef IfCondition() { return CompoundConditionalExpression(); }
  PPRef ElseIfCondition() { return CompoundConditionalExpression(); }

  PPRef Include() {
    TokenRef t;
    PPRef pt;
    const std::size_t conditionDepth = sh_.execStack.size();
    auto line_after = [&] { println(u"\n#line " + jdec(t->beginLine) + u": \"" + curFileStackTop() + u"\""); };
    switch (ntk()) {
      case RELATIVE:
        t = jj_consume_token(RELATIVE);
        pt = pp_token(t);
        if (emitExecSwitch) {
          localPlace(pt, true);
          line_after();
        } else {
          printCommentedLines(emitExecSwitch, u"#include <" + jdec(t->beginLine) + u">", jstring());
        }
        break;
      case STANDARD:
        t = jj_consume_token(STANDARD);
        pt = pp_token(t);
        if (emitExecSwitch) {
          standardPlace(pt, true);
          line_after();
        } else {
          printCommentedLines(emitExecSwitch, u"#include \"" + jdec(t->beginLine) + u"\"", jstring());
        }
        break;
      case MACEXPPATH:
        t = jj_consume_token(MACEXPPATH);
        pt = pp_token(t);
        pt->image = sh_.defs.expand(pt->image, true);
        if (emitExecSwitch) {
          standardPlace(pt, true);
          line_after();
        }
        break;
      case XSYMLINKPATH:
        t = jj_consume_token(XSYMLINKPATH);
        pt = pp_token(t);
        if (emitExecSwitch) {
          localPlace(pt, true);
          line_after();
        }
        break;
      default:
        jj_la1[7] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
    if (conditionDepth != sh_.execStack.size()) {
      addParseMessage(std::nullopt, u"Imbalance in sequence/nesting of compile-time conditions/logic in included file " + t->image);
      addParseMessage(std::nullopt, u"              " + execStackText());
      while (conditionDepth != sh_.execStack.size() && !sh_.execStack.empty()) emitExecSwitch = popExec()->emitExecSave;
    }
    return pt;
  }

  PPRef LineInfo() {
    TokenRef t;
    switch (ntk()) {
      case LINEINFO: t = jj_consume_token(LINEINFO); break;
      case NUMERIC:
        t = jj_consume_token(NUMERIC);
        t->image = u"#line " + t->image + u": \"" + curFileStackTop() + u"\"";
        println(t->image);
        token_source->SwitchTo(DEFAULT);
        break;
      default:
        jj_la1[8] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
    return pp_token(t);
  }

  PPRef Define() {
    // u, v, w and x are Tokens in Java holding PPTokens (or a new Token); x aliases u or w.
    TokenRef t;
    PPRef u;
    PPRef v;
    PPRef w;
    PPRef x;
    std::optional<std::vector<PPRef>> dargs;
    if (jj_2_10(2)) {
      t = jj_consume_token(MANIFEST);
      if (jj_2_8(2)) {
        switch (ntk()) {
          case MACROMV: case MACROMVTAG: case MACROARGSEND:
            u = pp_str(jstring());  // new Token(): never read
            if (!dargs) dargs.emplace();
            for (;;) {
              switch (ntk()) {
                case MACROMV: case MACROMVTAG: break;
                default:
                  jj_la1[9] = jj_gen;
                  goto label_6;
              }
              u = MacroArgs();
              dargs->push_back(u);
            }
          label_6:
            jj_consume_token(MACROARGSEND);
            break;
          case VALUES: case VALUESCMT: case MOREVAL: case QUOTED_VALUE: case MACRORV: case MACRORVCMT: case MQUOTED_VALUE:
            u = MacroVals();
            break;
          default:
            jj_la1[10] = jj_gen;
            jj_consume_token(-1);
            throw ParseException();
        }
        switch (ntk()) {
          case VALUES: case VALUESCMT: case MOREVAL: case QUOTED_VALUE: case MACRORV: case MACRORVCMT: case MQUOTED_VALUE:
            for (;;) {
              w = MacroVals();
              if (!x) {
                if (dargs) {
                  x = w;
                } else {
                  x = u;
                  x->image += w->image;
                }
              } else {
                x->image += w->image;
              }
              v = x;
              switch (ntk()) {
                case VALUES: case VALUESCMT: case MOREVAL: case QUOTED_VALUE: case MACRORV: case MACRORVCMT: case MQUOTED_VALUE:
                  break;
                default:
                  jj_la1[11] = jj_gen;
                  goto label_7;
              }
            }
          label_7:
            break;
          default:
            jj_la1[12] = jj_gen;
        }
      }
    } else if (jj_2_11(2)) {
      t = jj_consume_token(MANIFEST);
      u = MacroArgs();
      if (!dargs) dargs.emplace();
      dargs->push_back(u);
      if (jj_2_9(2)) v = Define();
    } else if (jj_2_12(2)) {
      t = jj_consume_token(MANIFEST);
      switch (ntk()) {
        case MACROMV: case MACROMVTAG:
          for (;;) {
            u = MacroArgs();
            if (!dargs) dargs.emplace();
            dargs->push_back(u);
            switch (ntk()) {
              case MACROMV: case MACROMVTAG: break;
              default:
                jj_la1[13] = jj_gen;
                goto label_8;
            }
          }
        label_8:
          switch (ntk()) {
            case VALUES: case VALUESCMT: case MOREVAL: case QUOTED_VALUE: case MACRORV: case MACRORVCMT: case MQUOTED_VALUE:
              v = MacroVals();
              break;
            default:
              jj_la1[14] = jj_gen;
          }
          break;
        default:
          jj_la1[15] = jj_gen;
      }
    } else {
      switch (ntk()) {
        case MANIFEST:
          t = jj_consume_token(MANIFEST);
          for (;;) {
            jj_consume_token(WS);
            switch (ntk()) {
              case WS: break;
              default:
                jj_la1[16] = jj_gen;
                goto label_9;
            }
          }
        label_9:
          u = Define();
          break;
        default:
          jj_la1[17] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
      }
    }
    PPRef pt = pp_token(t);
    if (!isDef(pt)) {
      const jstring dtext = dargs ? list_text(*dargs) : jstring(u"null");
      if (u && v) {
        PPRef pv = pp_token(v);
        setMacro(pt, dargs ? &*dargs : nullptr, pv);
        printCommentedLines(emitExecSwitch, u"#define " + pt->image + u"(" + dtext + u")  " + pv->image, jstring(u"DEFINED"));
      } else if (!u && !v) {
        setDef(pt);
        printCommentedLines(emitExecSwitch, u"#define " + pt->image, jstring(u"DEFINED"));
      } else if (v) {
        PPRef pv = pp_token(v);
        setDef(pt, pv);
        printCommentedLines(emitExecSwitch, u"#define " + pt->image + u"  " + pv->image, jstring(u"DEFINED"));
      } else if (u) {
        if (dargs) {
          PPRef pv = pp_str(jstring());
          setMacro(pt, &*dargs, pv);
          printCommentedLines(emitExecSwitch, u"#define " + pt->image + u"(" + dtext + u")  " + pv->image, jstring(u"DEFINED"));
        } else {
          PPRef pu = pp_token(u);
          setDef(pt, pu);
          printCommentedLines(emitExecSwitch, u"#define " + pt->image + u"  " + pu->image, jstring(u"DEFINED"));
        }
      }
    } else {
      if (verboseLevel == 5 || verboseLevel == 6)
        println(u"PreProcessor: " + curFileStackTop() + u"'" + jdec(t->beginLine) + u": " + t->image + u" aready defined. Undefine first.");
    }
    return pt;
  }

  PPRef UnDef() {
    TokenRef t = jj_consume_token(CONSTITUENT);
    PPRef pt = pp_token(t);
    if (isDef(pt)) UnDefine(pt);
    printCommentedLines(emitExecSwitch, u"#undef " + pt->image, std::nullopt);
    return pt;
  }

  PPRef MacroArgs() {
    TokenRef t;
    switch (ntk()) {
      case MACROMV: t = jj_consume_token(MACROMV); break;
      case MACROMVTAG: t = jj_consume_token(MACROMVTAG); break;
      default:
        jj_la1[18] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
    return pp_token(t);
  }

  PPRef MacroVals() {
    PPRef u = pp_str(jstring());  // u=new Token(); u.image=""
    switch (ntk()) {
      case VALUES: case VALUESCMT: case MOREVAL: case QUOTED_VALUE: u = Values(); break;
      case MACRORV: case MACRORVCMT: case MQUOTED_VALUE:
        for (;;) {
          switch (ntk()) {
            case MACRORV: {
              TokenRef t = jj_consume_token(MACRORV);
              u->image += t->image;
              break;
            }
            case MACRORVCMT: {
              TokenRef t = jj_consume_token(MACRORVCMT);
              t->image = u"/";
              break;
            }
            case MQUOTED_VALUE: {
              TokenRef t = jj_consume_token(MQUOTED_VALUE);
              u->image += u"\"" + t->image + u"\"";
              break;
            }
            default:
              jj_la1[19] = jj_gen;
              jj_consume_token(-1);
              throw ParseException();
          }
          if (!jj_2_13(2)) break;
        }
        if (jj_2_15(2)) {
          for (;;) {
            PPRef t = Values();
            u->image += t->image;
            if (!jj_2_14(2)) break;
          }
        }
        break;
      default:
        jj_la1[20] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
    return pp_token(u);
  }

  PPRef Pragma() {
    TokenRef u;
    for (;;) {
      TokenRef t = jj_consume_token(PRAGMA_EXPRN);
      if (!u) {
        u = t;
      } else {
        u->image += t->image;
      }
      if (!jj_2_16(2)) break;
    }
    PPRef pt = pp_str(u"#pragma");
    append(pt, u->image, emitExecSwitch);
    if (emitExecSwitch) {
      println(u"#pragma" + sh_.defs.expand(u->image, true));
    } else {
      printCommentedLines(emitExecSwitch, u"#pragma" + u->image, std::nullopt);
    }
    return pt;
  }

  PPRef IfDef() {
    TokenRef t = jj_consume_token(IFDEFED);
    PPRef pt = pp_token(t);
    if (verboseLevel == 7) print(curFileStackTop() + u"'" + jdec(t->beginLine) + u": " + t->image + u": ");
    setTruth(pt, isDef(pt));
    return pt;
  }

  PPRef IfDefExpr() {
    TokenRef t = jj_consume_token(IFDEF_EXPRN);
    PPRef pt = pp_token(t);
    if (verboseLevel == 7) print(curFileStackTop() + u"'" + jdec(t->beginLine) + u": " + t->image + u": ");
    setTruth(pt, isDef(pt));
    return pt;
  }

  PPRef IfNDef() {
    TokenRef t = jj_consume_token(IFNDEFED);
    PPRef pt = pp_token(t);
    if (verboseLevel == 6 || verboseLevel == 7) print(curFileStackTop() + u"'" + jdec(t->beginLine) + u" IFNDEF: ");
    setTruth(pt, isNDef(pt));
    return pt;
  }

  PPRef IfNDefExpr() {
    TokenRef t = jj_consume_token(IFNDEF_EXPRN);
    PPRef pt = pp_token(t);
    if (verboseLevel == 7) print(curFileStackTop() + u"'" + jdec(t->beginLine) + u": " + t->image + u": ");
    setTruth(pt, isNDef(pt));
    return pt;
  }

  PPRef Error() {
    TokenRef t = jj_consume_token(ERROR_EXPRN);
    printCommentedLines(emitExecSwitch, u"#error " + t->image, jstring(u"Error!"));
    if (emitExecSwitch) {
      addParseMessage(std::nullopt, curFileStackTop() + u"'" + jdec(t->beginLine) + u" #error Error:");
      addParseMessage(std::nullopt, t->image);
      throw ParseException(u"PreProcessor hit #error \"" + t->image + u"\"");
    }
    return pp_token(t);
  }

  PPRef Warning() {
    TokenRef t = jj_consume_token(WARNING_EXPRN);
    printCommentedLines(emitExecSwitch, u"#warning " + t->image, jstring(u"Warning!"));
    if (emitExecSwitch) {
      addParseMessage(std::nullopt, curFileStackTop() + u"'" + jdec(t->beginLine) + u" Warning: ");
      addParseMessage(std::nullopt, t->image);
    }
    return pp_token(t);
  }

  PPRef Info() {
    TokenRef t = jj_consume_token(INFO_EXPRN);
    return pp_token(t);  // Msg.info only
  }

  PPRef EndIf() { return pp_token(jj_consume_token(ENDIF)); }
  PPRef Else() { return pp_token(jj_consume_token(ELSE)); }

  PPRef If() {
    TokenRef t = jj_consume_token(IF);
    if (verboseLevel == 6 || verboseLevel == 7) print(curFileStackTop() + u"'" + jdec(t->beginLine) + u" IF: ");
    return pp_token(t);
  }

  PPRef ElIf() {
    TokenRef t = jj_consume_token(ELIF);
    if (verboseLevel == 6 || verboseLevel == 7) print(curFileStackTop() + u"'" + jdec(t->beginLine) + u" ElseIf: ");
    return pp_token(t);
  }

  PPRef Values() {
    PPRef pt;
    switch (ntk()) {
      case VALUES: {
        TokenRef t = jj_consume_token(VALUES);
        t->kind = getNumericType(t->image);
        pt = pp_token(t);
        break;
      }
      case QUOTED_VALUE: pt = pp_token(QuotedValue()); break;
      case VALUESCMT: {
        TokenRef t = jj_consume_token(VALUESCMT);
        t->image = u"/";
        pt = pp_token(t);
        break;
      }
      case MOREVAL: pt = pp_token(jj_consume_token(MOREVAL)); break;
      default:
        jj_la1[21] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
    join(pt);
    return pt;
  }

  PPRef QuotedValue() {
    jstring image = u"\"";
    TokenRef u = jj_consume_token(QUOTED_VALUE);
    image += u->image;
    image += u"\"";
    return pp_from(0, image, 0);  // new PPToken(t): t a new Token, kind 0, line 0
  }

  PPRef Text() {
    std::optional<jstring> lastToken;
    PPRef buf = pp_str(jstring());
    auto add = [&](const jstring& image, bool commentNL, bool keep) {
      bufAppendWithComment(buf, image, lastToken, commentNL);
      if (keep) {
        lastToken = image;
      } else {
        lastToken.reset();
      }
    };
    if (jj_2_32(3)) {
      for (;;) {
        switch (ntk()) {
          case OUTER_TEXT: {
            TokenRef u = jj_consume_token(OUTER_TEXT);
            add(u->image, false, true);
            while (jj_2_17(2)) add(NewLines()->image, false, false);
            break;
          }
          case OTHER_TEXT: add(jj_consume_token(OTHER_TEXT)->image, false, true); break;
          default:
            jj_la1[22] = jj_gen;
            jj_consume_token(-1);
            throw ParseException();
        }
        if (jj_2_18(2)) add(NewLines()->image, false, false);
        switch (ntk()) {
          case OTHER_TEXT: case QUOTED_TEXT:
            for (;;) {
              switch (ntk()) {
                case QUOTED_TEXT:
                  add(QuotedText()->image, true, true);
                  if (jj_2_19(2)) add(NewLines()->image, false, false);
                  break;
                case OTHER_TEXT: add(jj_consume_token(OTHER_TEXT)->image, false, true); break;
                default:
                  jj_la1[23] = jj_gen;
                  jj_consume_token(-1);
                  throw ParseException();
              }
              if (jj_2_20(2)) add(NewLines()->image, false, false);
              if (jj_2_21(2)) add(jj_consume_token(OTHER_TEXT)->image, false, true);
              if (jj_2_22(2)) add(NewLines()->image, false, false);
              if (!jj_2_23(2)) break;
            }
            break;
          default:
            jj_la1[24] = jj_gen;
        }
        if (jj_2_25(2)) {
          add(jj_consume_token(OTHER_TEXT)->image, false, true);
          while (jj_2_24(2)) add(NewLines()->image, false, false);
        }
        if (!jj_2_26(2)) break;
      }
    } else {
      switch (ntk()) {
        case OTHER_TEXT: case QUOTED_TEXT:
          for (;;) {
            switch (ntk()) {
              case QUOTED_TEXT:
                add(QuotedText()->image, true, true);
                if (jj_2_27(2)) add(NewLines()->image, false, false);
                break;
              case OTHER_TEXT: add(jj_consume_token(OTHER_TEXT)->image, false, true); break;
              default:
                jj_la1[25] = jj_gen;
                jj_consume_token(-1);
                throw ParseException();
            }
            if (jj_2_28(2)) add(NewLines()->image, false, false);
            if (jj_2_29(2)) add(jj_consume_token(OTHER_TEXT)->image, false, true);
            if (jj_2_30(2)) add(NewLines()->image, false, false);
            if (!jj_2_31(2)) break;
          }
          break;
        case EOLCMNTNL: case NEWLINE: case DIRLINE: case INCLINE: case PRAGLINE: case IFDLINE: case IFNDLINE: case ERRLINE:
        case UNDLINE: case CONLINE: case LINLINE:
          (void)NewLines();
          lastToken.reset();
          break;
        default:
          jj_la1[26] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
      }
    }
    return buf;
  }

  PPRef NewLines() {
    TokenRef t;
    switch (ntk()) {
      case NEWLINE: case EOLCMNTNL: case ERRLINE: case LINLINE: case PRAGLINE: case IFDLINE: case IFNDLINE: case DIRLINE:
      case UNDLINE: case CONLINE: case INCLINE:
        t = jj_consume_token(ntk());
        break;
      default:
        jj_la1[27] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
    return pp_token(t);
  }

  PPRef QuotedText() {
    TokenRef r;
    for (;;) {
      TokenRef t = jj_consume_token(QUOTED_TEXT);
      if (!r) {
        r = t;
      } else {
        r->image = r->image + t->image.substr(1);  // substring(1) of an empty image throws in Java too
      }
      switch (ntk()) {
        case QUOTED_TEXT: break;
        default:
          jj_la1[28] = jj_gen;
          return pp_token(r);
      }
    }
  }

  static bool expr_start(int k) {
    switch (k) {
      case IF: case ELSE: case NOT: case DEFINED: case HASINCLUDE: case HASINCLUDENEXT: case OPTIONED: case MINUS: case PLUS:
      case NUMERIC: case FP_NUMERIC: case CHAR_NUMERIC: case ITEM: case BEGITEM:
        return true;
      default: return false;
    }
  }

  PPRef CompoundConditionalExpression() {
    PPRef t;
    if (jj_2_34(2)) {
      t = ConditionalExpression();
    } else if (expr_start(ntk())) {
      if (jj_2_33(2)) {
        t = CompoundOrExpression();
      } else if (expr_start(ntk())) {
        t = CompoundAndExpression();
      } else {
        jj_la1[29] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
      }
    } else {
      jj_la1[30] = jj_gen;
      jj_consume_token(-1);
      throw ParseException();
    }
    return pp_copy(t);
  }

  PPRef CompoundAndExpression() {
    PPRef t = ConditionalExpression();
    while (jj_2_35(2)) {
      PPRef u = LogAnd();
      if (verboseLevel == 7) print(u->image);
      PPRef v = ConditionalExpression();
      setTruth(t, getTruth(t) && getTruth(v));
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef CompoundOrExpression() {
    PPRef t = ConditionalExpression();
    while (jj_2_36(2)) {
      PPRef u = LogOr();
      if (verboseLevel == 7) print(u->image);
      PPRef v = ConditionalExpression();
      setTruth(t, getTruth(t) || getTruth(v));
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef ConditionalExpression() {
    PPRef t = LogicalOrExpression();
    while (jj_2_37(2)) {
      (void)Qmark();
      PPRef i = LogicalOrExpression();
      (void)ElseMark();
      PPRef e = LogicalOrExpression();
      t = getTruth(t) ? i : e;
    }
    return t;
  }

  PPRef LogicalOrExpression() {
    PPRef t = LogicalAndExpression();
    while (jj_2_38(2)) {
      PPRef u = LogOr();
      if (verboseLevel == 7) print(u->image);
      PPRef v = LogicalAndExpression();
      setTruth(t, getTruth(t) || getTruth(v));
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef LogicalAndExpression() {
    PPRef t = EqualityExpression();
    while (jj_2_39(2)) {
      PPRef u = LogAnd();
      if (verboseLevel == 7) print(u->image);
      PPRef v = EqualityExpression();
      setTruth(t, getTruth(t) && getTruth(v));
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef EqualityExpression() {
    PPRef t = InEqualityExpression();
    while (jj_2_40(2)) {
      PPRef u = EqualTo();
      if (verboseLevel == 7) print(u->image);
      PPRef v = InEqualityExpression();
      setTruth(t, compareTo(t, v) == 0);
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef InEqualityExpression() {
    PPRef t = RelationalExpression();
    while (jj_2_41(2)) {
      PPRef u = NotEqualTo();
      if (verboseLevel == 7) print(u->image);
      PPRef v = RelationalExpression();
      setTruth(t, compareTo(t, v) != 0);
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef RelationalExpression() {
    PPRef t = LessExpression();
    while (jj_2_42(2)) {
      PPRef u = LessThan();
      if (verboseLevel == 7) print(u->image);
      PPRef v = LessExpression();
      setTruth(t, compareTo(t, v) < 0);
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef LessExpression() {
    PPRef t = LessThanOrEqualExpression();
    while (jj_2_43(2)) {
      PPRef u = LessThan();
      if (verboseLevel == 7) print(u->image);
      PPRef v = LessThanOrEqualExpression();
      setTruth(t, compareTo(t, v) < 0);
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef LessThanOrEqualExpression() {
    PPRef t = GreaterThanOrEqualExpression();
    for (;;) {
      if (ntk() != LE) {
        jj_la1[31] = jj_gen;
        break;
      }
      PPRef u = LessThanOrEqual();
      if (verboseLevel == 7) print(u->image);
      PPRef v = GreaterThanOrEqualExpression();
      setTruth(t, compareTo(t, v) <= 0);
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef GreaterThanOrEqualExpression() {
    PPRef t = GreaterThanExpression();
    for (;;) {
      if (ntk() != GE) {
        jj_la1[32] = jj_gen;
        break;
      }
      PPRef u = GreaterThanOrEqual();
      if (verboseLevel == 7) print(u->image);
      PPRef v = GreaterThanExpression();
      setTruth(t, compareTo(t, v) >= 0);
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef GreaterThanExpression() {
    PPRef t = Expression();
    for (;;) {
      if (ntk() != GT) {
        jj_la1[33] = jj_gen;
        break;
      }
      PPRef u = GreaterThan();
      if (verboseLevel == 7) print(u->image);
      PPRef v = Expression();
      setTruth(t, compareTo(t, v) > 0);
      if (verboseLevel == 7) print(u": ");
    }
    return t;
  }

  PPRef LogOr() { return pp_token(jj_consume_token(LOG_OR)); }
  PPRef LogAnd() { return pp_token(jj_consume_token(LOG_AND)); }
  PPRef EqualTo() { return pp_token(jj_consume_token(EQ)); }
  PPRef NotEqualTo() { return pp_token(jj_consume_token(NEQ)); }
  PPRef LessThan() { return pp_token(jj_consume_token(LT)); }
  PPRef LessThanOrEqual() { return pp_token(jj_consume_token(LE)); }
  PPRef GreaterThan() { return pp_token(jj_consume_token(GT)); }
  PPRef GreaterThanOrEqual() { return pp_token(jj_consume_token(GE)); }
  PPRef Qmark() { return pp_token(jj_consume_token(QMARK)); }
  PPRef ElseMark() { return pp_token(jj_consume_token(COLON)); }

  PPRef Assertion() {
    switch (ntk()) {
      case DEFINED: {
        TokenRef t = jj_consume_token(DEFINED);
        if (verboseLevel == 7) print(t->image);
        PPRef pt = Expression();
        pt = pp_copy(pt);
        setTruth(pt, isDef(pt) || (pt->kind == FP_NUMERIC || pt->kind == NUMERIC || pt->kind == CHAR_NUMERIC));
        return pt;
      }
      case HASINCLUDE: case HASINCLUDENEXT: case OPTIONED: {
        switch (ntk()) {
          case OPTIONED: jj_consume_token(OPTIONED); break;
          case HASINCLUDE: jj_consume_token(HASINCLUDE); break;
          case HASINCLUDENEXT: {
            TokenRef t = jj_consume_token(HASINCLUDENEXT);
            if (verboseLevel == 7) print(t->image);
            break;
          }
          default:
            jj_la1[34] = jj_gen;
            jj_consume_token(-1);
            throw ParseException();
        }
        jj_consume_token(BEGITEM);
        PPRef pt = Expression();
        jj_consume_token(ENDITEM);
        return pt;
      }
      default:
        jj_la1[35] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
  }

  PPRef Expression() { return InclusiveORExpression(); }

  PPRef InclusiveORExpression() {
    PPRef obj = ExclusiveORExpression();
    while (jj_2_44(2)) {
      TokenRef op = jj_consume_token(OR);
      PPRef obj2 = ExclusiveORExpression();
      obj = computeBinary(obj, op, obj2);
    }
    return obj;
  }

  PPRef ExclusiveORExpression() {
    PPRef obj = ANDExpression();
    while (jj_2_45(2)) {
      TokenRef op = jj_consume_token(XOR);
      PPRef obj2 = ANDExpression();
      obj = computeBinary(obj, op, obj2);
    }
    return obj;
  }

  PPRef ANDExpression() {
    PPRef obj = ShiftExpression();
    while (jj_2_46(2)) {
      TokenRef op = jj_consume_token(AND);
      PPRef obj2 = ShiftExpression();
      obj = computeBinary(obj, op, obj2);
    }
    return obj;
  }

  PPRef ShiftExpression() {
    PPRef obj = AdditiveExpression();
    while (jj_2_47(2)) {
      TokenRef op;
      switch (ntk()) {
        case LSH: op = jj_consume_token(LSH); break;
        case RSH: op = jj_consume_token(RSH); break;
        default:
          jj_la1[36] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
      }
      PPRef obj2 = AdditiveExpression();
      obj = computeBinary(obj, op, obj2);
    }
    return obj;
  }

  PPRef AdditiveExpression() {
    PPRef obj = MultiplicativeExpression();
    while (jj_2_48(2)) {
      TokenRef op;
      switch (ntk()) {
        case PLUS: op = jj_consume_token(PLUS); break;
        case MINUS: op = jj_consume_token(MINUS); break;
        default:
          jj_la1[37] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
      }
      PPRef obj2 = MultiplicativeExpression();
      obj = computeBinary(obj, op, obj2);
    }
    return obj;
  }

  PPRef MultiplicativeExpression() {
    PPRef obj = UnaryExpression();
    while (jj_2_49(2)) {
      TokenRef op;
      switch (ntk()) {
        case TIMES: op = jj_consume_token(TIMES); break;
        case DIVIDE: op = jj_consume_token(DIVIDE); break;
        case MOD: op = jj_consume_token(MOD); break;
        default:
          jj_la1[38] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
      }
      PPRef obj2 = UnaryExpression();
      obj = computeBinary(obj, op, obj2);
    }
    return obj;
  }

  PPRef UnaryExpression() {
    PPRef obj;
    if (jj_2_50(3)) {
      obj = LogNegation();
    } else {
      switch (ntk()) {
        case PLUS:
          jj_consume_token(PLUS);
          obj = LogNegation();
          break;
        case MINUS: {
          TokenRef op = jj_consume_token(MINUS);
          obj = LogNegation();
          obj = computeUnary(obj, op);
          break;
        }
        default:
          jj_la1[39] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
      }
    }
    return obj;
  }

  PPRef LogNegation() {
    bool negate = false;
    for (;;) {
      if (ntk() != NOT) {
        jj_la1[40] = jj_gen;
        break;
      }
      TokenRef t = jj_consume_token(NOT);
      negate = true;
      if (verboseLevel == 7) print(t->image);
    }
    PPRef pt = ValueExpression();
    if (negate) pt->contradict = true;
    return pt;
  }

  PPRef ValueExpression() {
    std::vector<PPRef> dargs;
    if (jj_2_52(2)) {
      TokenRef t;
      switch (ntk()) {
        case NUMERIC: case FP_NUMERIC: case CHAR_NUMERIC: case ELSE: case IF: t = jj_consume_token(ntk()); break;
        default:
          jj_la1[41] = jj_gen;
          jj_consume_token(-1);
          throw ParseException();
      }
      if (verboseLevel == 7) print(t->image);
      PPRef pt = pp_token(t);
      setTruth(pt, compareToZero(pt) != 0);
      return pt;
    }
    switch (ntk()) {
      case BEGITEM: {
        jj_consume_token(BEGITEM);
        PPRef pt = CompoundConditionalExpression();
        jj_consume_token(ENDITEM);
        return pt;
      }
      case DEFINED: case HASINCLUDE: case HASINCLUDENEXT: case OPTIONED: return Assertion();
      case ITEM: {
        TokenRef t = jj_consume_token(ITEM);
        if (jj_2_51(4)) {
          jj_consume_token(BEGITEM);
          for (;;) {
            PPRef tv = Expression();
            dargs.push_back(tv);
            if (!expr_start(ntk())) {
              jj_la1[42] = jj_gen;
              break;
            }
          }
          jj_consume_token(ENDITEM);
        }
        if (verboseLevel == 7) print(t->image);
        PPRef pt = pp_token(t);
        if (!dargs.empty()) {
          pt->image += u"(";
          std::size_t index = 0;
          for (const auto& atok : dargs) {
            if (index++ != 0) pt->image += u",";
            pt->image += atok->image;
          }
          pt->image += u")";
          pt->image = sh_.defs.expand(pt->image, true);
          if (const auto val = evaluate_to_long(pt->image)) {
            pt->image = jdec(*val);
            pt->kind = NUMERIC;
            setTruth(pt, true);
            if (*val == 0) setTruth(pt, false);
            return pt;
          }
        }
        setTruth(pt, isDef(pt));
        if (getTruth(pt)) {
          PPRef tv = getDef(pt);
          if (pt->image != tv->image) {
            tv->image = sh_.defs.expand(tv->image, true);
            tv->kind = getNumericType(tv->image);
          }
          const auto val = evaluate_to_long(tv->image);
          setTruth(pt, true);
          if (val) {
            pt->image = jdec(*val);
            pt->kind = NUMERIC;
            if (*val == 0) setTruth(pt, false);
          }
        }
        return pt;
      }
      default:
        jj_la1[43] = jj_gen;
        jj_consume_token(-1);
        throw ParseException();
    }
  }

};

}  // namespace
}  // namespace pp

// --- The public face ----------------------------------------------------------------------------

struct GhidraPreprocessor::Impl {
  explicit Impl(std::filesystem::path dir) : shared(std::move(dir)), top(shared) {
    // A macro's replacements are where a long expansion spends its time: the monitor looks in there.
    shared.defs.set_step([s = &shared] {
      s->tick.tick([s] {
        ParseProgress at;
        at.stage = ParseProgress::Stage::Preprocessing;
        at.file = jlang::to_utf8(s->fileStack.empty() ? jstring() : s->fileStack.back());
        return at;
      });
    });
  }
  pp::Shared shared;
  pp::PreProcessor top;
};

GhidraPreprocessor::GhidraPreprocessor(std::filesystem::path working_dir)
    : impl_(std::make_unique<Impl>(std::move(working_dir))) {}
GhidraPreprocessor::~GhidraPreprocessor() = default;

namespace {
std::vector<jstring> u16_all(const std::vector<std::string>& v) {
  std::vector<jstring> out;
  out.reserve(v.size());
  for (const auto& s : v) out.push_back(jlang::from_utf8(s));
  return out;
}
/// A Throwable's getMessage() as CParserUtils passes it on.
template <typename F>
auto guarded(F&& f) -> Result<decltype(f())> {
  try {
    if constexpr (std::is_void_v<decltype(f())>) {
      f();
      return {};
    } else {
      return f();
    }
  } catch (const ParseException& e) {
    return fail(Errc::Parse, jlang::to_utf8(e.text()));
  } catch (const TokenMgrError& e) {
    return fail(Errc::Parse, jlang::to_utf8(e.message));
  } catch (const jlang::RuntimeException& e) {
    return fail(Errc::Parse, jlang::to_utf8(e.message));
  } catch (const ParseCanceled&) {
    return fail(Errc::Canceled, "the parse was canceled");
  }
}
}  // namespace

Result<void> GhidraPreprocessor::set_args(const std::vector<std::string>& args) {
  return guarded([&] { impl_->top.setArgs(u16_all(args)); });
}

void GhidraPreprocessor::set_monitor(const ParseMonitor* monitor) { impl_->shared.tick.set(monitor); }

void GhidraPreprocessor::add_include_paths(const std::vector<std::string>& paths) { impl_->top.addIncludePaths(u16_all(paths)); }

Result<bool> GhidraPreprocessor::parse(const std::string& filename) {
  return guarded([&] { return impl_->top.parse(jlang::from_utf8(filename)); });
}

const std::string& GhidraPreprocessor::output() const { return impl_->shared.out.bytes(); }

std::string GhidraPreprocessor::parse_messages() const { return jlang::to_utf8(impl_->shared.parseMessages); }

Result<std::vector<DefineEquate>> GhidraPreprocessor::define_equates() {
  return guarded([&] {
    std::vector<DefineEquate> out;
    auto& defs = impl_->shared.defs;
    for (const auto& name : defs.getDefineNames()) {
      auto strValue = defs.expandDefine(name);
      if (!strValue) continue;
      const jstring stripped = DefineTable::stripCast(*strValue);
      std::optional<std::int64_t> lvalue = DefineTable::getCValue(stripped);
      if (!lvalue) {
        try {
          lvalue = evaluate_to_long(stripped);
        } catch (const jlang::RuntimeException&) {
        }
        if (!lvalue) continue;
      }
      DefineEquate e;
      e.name = jlang::to_utf8(name);
      e.value = *lvalue;
      if (const auto file = DefineTable::getFileName(defs.getDefinitionPath(name))) e.header = jlang::to_utf8(*file);
      out.push_back(std::move(e));
    }
    return out;
  });
}

}  // namespace geryon::cparse
