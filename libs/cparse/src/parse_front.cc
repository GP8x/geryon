#include "geryon/cparse/parse_front.hh"

#include <fstream>
#include <iterator>

#include "c_parser.hh"
#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "jlang.hh"

namespace geryon::cparse {

using jlang::jstring;

namespace {

/// BufferedReader.readLine over decoded text: lines end at \n, \r or \r\n.
std::vector<jstring> read_lines(const jstring& text) {
  std::vector<jstring> lines;
  std::size_t at = 0;
  while (at < text.size()) {
    std::size_t e = at;
    while (e < text.size() && text[e] != u'\n' && text[e] != u'\r') ++e;
    lines.emplace_back(text.substr(at, e - at));
    if (e < text.size() && text[e] == u'\r' && e + 1 < text.size() && text[e + 1] == u'\n') ++e;
    at = e + 1;
  }
  return lines;
}

}  // namespace

ParserProfile read_profile(std::string_view bytes) {
  const auto lines = read_lines(jlang::from_utf8(bytes));
  ParserProfile p;
  std::size_t i = 0;
  auto section = [&](auto&& take) {
    while (i < lines.size()) {
      const jstring line = jlang::trim(lines[i++]);
      if (line.empty()) break;
      take(line);
    }
  };
  section([&](const jstring& l) { p.files.push_back(jlang::to_utf8(l)); });
  jstring opts;
  section([&](const jstring& l) { opts += l + u"\n"; });
  p.options = jlang::to_utf8(opts);
  section([&](const jstring& l) { p.include_paths.push_back(jlang::to_utf8(l)); });
  auto next_nonblank = [&]() -> std::optional<std::string> {
    while (i < lines.size()) {
      const jstring line = jlang::trim(lines[i++]);
      if (!line.empty()) return jlang::to_utf8(line);
    }
    return std::nullopt;
  };
  p.language = next_nonblank();
  p.compiler = next_nonblank();
  return p;
}

Result<ParserProfile> load_profile(const std::filesystem::path& file) {
  std::ifstream in(file, std::ios::binary);
  if (!in) return fail(Errc::NotFound, "Could not find file\n" + file.string());
  const std::string bytes{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
  return read_profile(bytes);
}

std::vector<std::string> parse_options(std::string_view options) {
  const jstring text = jlang::from_utf8(options);
  std::vector<std::string> list;
  // StringTokenizer(options, "\r\n"): the runs between line ends.
  std::size_t at = 0;
  while (at < text.size()) {
    while (at < text.size() && (text[at] == u'\r' || text[at] == u'\n')) ++at;
    if (at >= text.size()) break;
    std::size_t e = at;
    while (e < text.size() && text[e] != u'\r' && text[e] != u'\n') ++e;
    const jstring val = jlang::trim(text.substr(at, e - at));
    at = e;
    jstring arg;
    bool parseQuote = false;
    for (const char16_t ch : val) {
      if (ch == u'"') {
        parseQuote = !parseQuote;
        continue;
      }
      if (ch == u'-' && !parseQuote) {
        const jstring sarg = jlang::trim(arg);
        if (!sarg.empty()) list.push_back(jlang::to_utf8(sarg));
      }
      arg.push_back(ch);  // the switch falls through to append, '-' too
    }
    const jstring sarg = jlang::trim(arg);
    if (!sarg.empty()) list.push_back(jlang::to_utf8(sarg));
  }
  return list;
}

Result<Preprocessed> preprocess_files(const std::vector<std::string>& files, const std::vector<std::string>& include_paths,
                                      const std::vector<std::string>& args, const std::filesystem::path& working_dir, const ParseMonitor* monitor) {
  GhidraPreprocessor cpp(working_dir);
  cpp.set_monitor(monitor);
  const auto canceled = [&] { return monitor != nullptr && monitor->cancel != nullptr && monitor->cancel->load(); };
  std::optional<Error> stopped;  // a cancel, which ends the whole parse
  // setArgs is outside parseHeaderFiles' try: what it throws ends the whole parse.
  if (auto r = cpp.set_args(args); !r) return std::unexpected(r.error());
  cpp.add_include_paths(include_paths);
  Preprocessed out;
  bool parseSucceeded = true;
  auto parse_file = [&](const std::string& name) -> bool {
    if (canceled()) {
      stopped = Error{Errc::Canceled, "the parse was canceled"};
      return false;
    }
    auto r = cpp.parse(name);
    if (!r) {
      if (r.error().code == Errc::Canceled) stopped = r.error();
      out.failure = r.error().message;
      return false;
    }
    return true;
  };
  for (const auto& filename : files) {
    const jstring jname = jlang::from_utf8(filename);
    if (jlang::trim(jname).starts_with(u"#")) continue;
    std::filesystem::path p(filename);
    if (p.is_relative()) p = working_dir / p;
    std::error_code ec;
    if (std::filesystem::is_directory(p, ec)) {
      // file.list(): its order; each child a .h by name; getAbsolutePath of the given path.
      jstring abs = jlang::from_utf8(filename);
      if (!abs.starts_with(u"/")) abs = jlang::from_utf8(working_dir.string()) + u"/" + abs;
      for (std::filesystem::directory_iterator it(p, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string child = it->path().filename().string();
        if (!child.ends_with(".h")) continue;
        if (!parse_file(jlang::to_utf8(abs) + "/" + child)) {
          parseSucceeded = false;
          break;
        }
      }
      if (!parseSucceeded) break;
    } else if (!parse_file(filename)) {
      parseSucceeded = false;
      break;
    }
  }
  if (stopped) return std::unexpected(*stopped);
  out.output = cpp.output() + "\n";
  out.messages = cpp.parse_messages();
  out.succeeded = parseSucceeded;
  if (parseSucceeded) {
    auto eq = cpp.define_equates();
    if (!eq) return std::unexpected(eq.error());
    out.equates = std::move(*eq);
  }
  return out;
}

Result<HeaderParse> parse_header_files(edit::TypeMaker& maker, const std::vector<std::string>& files,
                                       const std::vector<std::string>& include_paths, const std::vector<std::string>& args,
                                       const std::filesystem::path& working_dir, std::string_view archive_name, const ParseMonitor* monitor) {
  HeaderParse out;
  auto pre = preprocess_files(files, include_paths, args, working_dir, monitor);
  if (!pre) return std::unexpected(pre.error());
  out.cpp = std::move(*pre);
  if (!out.cpp.succeeded) return out;  // CParseResults(cpp, cppMessages, "", false)
  // populateDefineEquates, then the C parser over what was printed. Many types are made, and each
  // read again by its id as it's needed: views of what's stored are shallow and cut as they go.
  maker.cut_stale_views(true);
  maker.shallow_views(true);
  // Too many changes to list one by one: the step says it changed everything.
  maker.editor().list_no_type_changes();
  if (auto r = add_define_equates(maker, out.cpp.equates); !r) return std::unexpected(r.error());
  // The parser reads what was printed (bos), not the file println(bos) wrote with its newline.
  std::string_view printed = out.cpp.output;
  if (printed.ends_with('\n')) printed.remove_suffix(1);
  auto c = parse_c(maker, printed, archive_name, monitor);
  if (!c) return std::unexpected(c.error());
  out.c_messages = std::move(c->messages);
  out.c_succeeded = c->succeeded;
  out.thrown = std::move(c->thrown);
  return out;
}

}  // namespace geryon::cparse
