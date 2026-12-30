// Legacy Ghidra scripts.

#include "geryon/fallback/ghidra_scripts.hh"

#include <algorithm>
#include <fstream>
#include <regex>
#include <sstream>
#include <system_error>

namespace geryon::fallback {

namespace {

std::string trim(std::string_view s) {
  const auto first = s.find_first_not_of(" \t\r");
  if (first == std::string_view::npos) return {};
  const auto last = s.find_last_not_of(" \t\r");
  return std::string(s.substr(first, last - first + 1));
}

bool starts_with_any(std::string_view s, std::initializer_list<std::string_view> prefixes) {
  return std::ranges::any_of(prefixes, [&](std::string_view p) { return s.starts_with(p); });
}

}  // namespace

std::optional<GhidraScript> read_ghidra_script(const std::filesystem::path& file) {
  std::ifstream in(file);
  if (!in) return std::nullopt;
  GhidraScript s;
  s.file = file;
  s.name = file.stem().string();
  s.kind = file.extension() == ".py" ? GhidraScript::Kind::Python : GhidraScript::Kind::Java;
  const std::string prefix = s.kind == GhidraScript::Kind::Java ? "//" : "#";
  // ScriptInfo.parseHeader: a block comment (the license's) skipped, then the comment lines at
  // the top: @-tags, and before the first of them the description; blank lines between.
  std::string line;
  std::string description;
  bool tagged = false;
  bool block = false;
  while (std::getline(in, line)) {
    const std::string t = trim(line);
    if (block) {
      if (t.find("*/") != std::string::npos) block = false;
      continue;
    }
    if (s.kind == GhidraScript::Kind::Java && t.starts_with("/*")) {
      block = t.find("*/", 2) == std::string::npos;
      continue;
    }
    if (line.starts_with(prefix)) {
      const std::string text = trim(std::string_view(line).substr(prefix.size()));
      if (text.starts_with('@')) {
        tagged = true;
        const auto space = text.find_first_of(" \t");
        const std::string tag = text.substr(1, space == std::string::npos ? std::string::npos : space - 1);
        const std::string value = space == std::string::npos ? std::string() : trim(std::string_view(text).substr(space));
        if (tag == "category") s.category = value;
        if (tag == "author") s.author = value;
        if (tag == "menupath") s.menupath = value;
        if (tag == "keybinding") s.keybinding = value;
        if (tag == "toolbar") s.toolbar = value;
        if (tag == "runtime") s.runtime = value;
      } else if (!tagged && !text.empty()) {
        description += (description.empty() ? "" : " ") + text;
      }
      continue;
    }
    if (t.empty()) continue;
    // A Python script's module docstring counts as its description when there's none yet.
    if (s.kind == GhidraScript::Kind::Python && description.empty() && starts_with_any(t, {"\"\"\"", "'''"})) {
      const std::string quote = t.substr(0, 3);
      std::string doc = t.substr(3);
      while (doc.find(quote) == std::string::npos && std::getline(in, line)) doc += " " + trim(line);
      doc = trim(doc.substr(0, doc.find(quote)));
      description = doc;
      continue;
    }
    break;
  }
  s.description = description;
  return s;
}

bool is_ghidra_python(const std::filesystem::path& file) {
  std::ifstream in(file);
  if (!in) return false;
  std::stringstream text;
  text << in.rdbuf();
  const std::string body = text.str();
  static const std::regex tags(R"(^#\s*@(category|runtime|menupath|keybinding|toolbar|author)\b)", std::regex::multiline);
  if (std::regex_search(body, tags)) return true;
  static const std::regex geryon(R"(^\s*(import\s+geryon|from\s+geryon\b))", std::regex::multiline);
  return body.find("currentProgram") != std::string::npos && !std::regex_search(body, geryon);
}

std::vector<GhidraScript> find_ghidra_scripts(const std::vector<std::filesystem::path>& user_dirs, const std::optional<std::filesystem::path>& install_root) {
  std::vector<GhidraScript> out;
  const auto scan = [&](const std::filesystem::path& dir, bool read_only) {
    std::error_code ec;
    std::vector<std::filesystem::path> files;
    for (const auto& entry : std::filesystem::directory_iterator(dir, ec)) {
      const std::filesystem::path& p = entry.path();
      if (!entry.is_regular_file(ec)) continue;
      if (p.extension() == ".java" || (p.extension() == ".py" && is_ghidra_python(p))) files.push_back(p);
    }
    std::ranges::sort(files);
    for (const auto& p : files) {
      if (auto s = read_ghidra_script(p)) {
        s->read_only = read_only;
        out.push_back(std::move(*s));
      }
    }
  };
  for (const auto& d : user_dirs) scan(d, false);
  if (install_root) {
    // Ghidra/<group>/<module>/ghidra_scripts, by module.
    std::error_code ec;
    std::vector<std::filesystem::path> dirs;
    for (const auto& group : std::filesystem::directory_iterator(*install_root / "Ghidra", ec)) {
      for (const auto& module : std::filesystem::directory_iterator(group.path(), ec)) {
        if (std::filesystem::is_directory(module.path() / "ghidra_scripts", ec)) dirs.push_back(module.path() / "ghidra_scripts");
      }
    }
    std::ranges::sort(dirs);
    for (const auto& d : dirs) scan(d, true);
  }
  return out;
}

Result<Command> script_command(const ghidra_env::Install& install, const ScriptRun& run, const std::filesystem::path& state_dir, std::int64_t heap,
                               const std::filesystem::path& log_file, const std::filesystem::path& script_log,
                               const std::optional<std::filesystem::path>& java_home) {
  auto c = upgrade_command(install, run.project, run.program, heap, log_file, java_home);
  if (!c) return c;
  // The script's own folder first, then GeryonState's.
  c->args.insert(c->args.end(), {"-scriptPath", run.script.parent_path().string() + ";" + state_dir.string(), "-scriptlog", script_log.string()});
  if (!run.properties_dir.empty()) c->args.insert(c->args.end(), {"-propertiesPath", run.properties_dir.string()});
  if (run.read_only) c->args.emplace_back("-readOnly");
  c->args.insert(c->args.end(), {"-preScript", "GeryonState.java"});
  if (run.address) c->args.push_back("address=" + *run.address);
  for (const auto& [first, last] : run.selection) c->args.push_back("selection=" + first + "-" + last);
  for (const auto& [first, last] : run.highlight) c->args.push_back("highlight=" + first + "-" + last);
  c->args.insert(c->args.end(), {"-postScript", run.script.filename().string()});
  c->args.insert(c->args.end(), run.args.begin(), run.args.end());
  return c;
}

Result<void> write_state_script(const std::filesystem::path& dir) {
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return fail(Errc::Io, "can't make " + dir.string() + ": " + ec.message());
  std::ofstream out(dir / "GeryonState.java", std::ios::trunc);
  out << R"java(// Sets currentAddress, currentSelection and currentHighlight from Geryon's window for the
// script that runs after this one: headless Ghidra hands the same GhidraState on, and
// a script's own fields are what GhidraScript.execute writes back to it as it ends.
//@category Geryon

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.util.ProgramLocation;
import ghidra.program.util.ProgramSelection;

public class GeryonState extends GhidraScript {
	@Override
	public void run() throws Exception {
		AddressSet selection = new AddressSet();
		AddressSet highlight = new AddressSet();
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("address=")) {
				Address a = currentProgram.getAddressFactory().getAddress(arg.substring(8));
				if (a != null) {
					currentAddress = a;
					currentLocation = new ProgramLocation(currentProgram, a);
				}
			}
			else if (arg.startsWith("selection=") || arg.startsWith("highlight=")) {
				String range = arg.substring(10);
				int dash = range.lastIndexOf('-');
				Address first = currentProgram.getAddressFactory().getAddress(range.substring(0, dash));
				Address last = currentProgram.getAddressFactory().getAddress(range.substring(dash + 1));
				if (first != null && last != null) {
					(arg.startsWith("selection=") ? selection : highlight).add(first, last);
				}
			}
		}
		if (!selection.isEmpty()) {
			currentSelection = new ProgramSelection(selection);
		}
		if (!highlight.isEmpty()) {
			currentHighlight = new ProgramSelection(highlight);
		}
	}
}
)java";
  if (!out) return fail(Errc::Io, "can't write " + (dir / "GeryonState.java").string());
  return {};
}

Result<void> write_properties(const std::filesystem::path& dir, const std::filesystem::path& script,
                              const std::vector<std::pair<std::string, std::string>>& properties) {
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return fail(Errc::Io, "can't make " + dir.string() + ": " + ec.message());
  // GhidraScriptProperties: <Script>.properties where -propertiesPath points, a line each, its key
  // before the first '=' and its value after, both trimmed and taken as they are. An ask*()'s key
  // is its title and message ("Name What?").
  for (const auto& [key, value] : properties) {
    if (key.find('=') != std::string::npos || key.find('\n') != std::string::npos || value.find('\n') != std::string::npos) {
      return fail(Errc::InvalidArgument, "a .properties line can't hold '" + key + "': no '=' in a key, nor a new line in either");
    }
  }
  std::ofstream out(dir / (script.stem().string() + ".properties"), std::ios::trunc);
  for (const auto& [key, value] : properties) out << key << " = " << value << '\n';
  if (!out) return fail(Errc::Io, "can't write " + (dir / (script.stem().string() + ".properties")).string());
  return {};
}

std::vector<std::string> ghidra_script_asks(const std::filesystem::path& file) {
  std::ifstream in(file);
  if (!in) return {};
  std::stringstream text;
  text << in.rdbuf();
  const std::string body = text.str();
  // ask<Name>( "title" [, "message"] — a string literal in either quote (Python's too).
  static const std::regex call(R"re(\b(ask[A-Z]\w*)\s*\(\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')(?:\s*,\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'))?)re");
  const auto literal = [](const std::string& quoted) {
    std::string out;
    for (std::size_t i = 1; i + 1 < quoted.size(); ++i) {
      char ch = quoted[i];
      if (ch == '\\' && i + 2 < quoted.size()) {
        ch = quoted[++i];
        if (ch == 'n') ch = '\n';
        else if (ch == 't') ch = '\t';
      }
      out += ch;
    }
    return trim(out);
  };
  std::vector<std::string> keys;
  for (auto it = std::sregex_iterator(body.begin(), body.end(), call); it != std::sregex_iterator(); ++it) {
    const std::string ask = (*it)[1].str();
    if (ask == "askValues" || ask == "askPassword") continue;  // their keys aren't the title's
    std::string key = literal((*it)[2].str());
    if (ask != "askProgram" && ask != "askDomainFile" && ask != "askProjectFolder") {
      if (!(*it)[3].matched) continue;  // a message that isn't a literal: its key can't be known
      key += " " + literal((*it)[3].str());
    }
    key = trim(key);
    if (key.empty() || key.find_first_of("=\n") != std::string::npos) continue;
    if (std::ranges::find(keys, key) == keys.end()) keys.push_back(key);
  }
  return keys;
}

std::string script_log_line(std::string_view line, std::string_view script_name) {
  // "<date> INFO  <Script>.java> text (GhidraScript)": what the script printed, as it printed it.
  for (const std::string_view ext : {".java> ", ".py> "}) {
    const std::string marker = std::string(script_name) + std::string(ext);
    if (const auto at = line.find(marker); at != std::string_view::npos) {
      std::string text(line.substr(at + marker.size()));
      while (!text.empty() && (text.back() == ' ' || text.back() == '\r' || text.back() == '\t')) text.pop_back();
      if (text.ends_with(" (GhidraScript)")) text.resize(text.size() - std::string_view(" (GhidraScript)").size());
      return text;
    }
  }
  return std::string(line);
}

}  // namespace geryon::fallback
