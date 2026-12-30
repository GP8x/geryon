#include "geryon/fallback/fallback.hh"

#include <algorithm>
#include <fstream>

namespace geryon::fallback {

Result<void> register_settings(settings::Registry& registry) {
  using settings::Spec;
  using settings::Type;
  {
    Spec s;
    s.key = std::string(keys::analyze.name);
    s.type = Type::Bool;
    s.default_value = true;
    s.category = "Import";
    s.doc = "Ghidra's auto-analysis runs after a fallback import; the import dialog starts with this.";
    s.scopes = settings::kUpToProject;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::max_jobs.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{1};
    s.min = 1;
    s.max = 16;
    s.category = "Import";
    s.doc = "How many headless Ghidra jobs may run at once; each is a JVM with its own heap.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  {
    Spec s;
    s.key = std::string(keys::heap.name);
    s.type = Type::Int;
    s.default_value = std::int64_t{0};
    s.min = 0;
    s.category = "Import";
    s.doc = "Java heap, in MiB, for each headless Ghidra job; 0 means a quarter of available memory, "
            "between 1 and 8 GiB.";
    s.scopes = settings::kSystemAndUser;
    s.level = settings::Level::Advanced;
    if (auto r = registry.add(std::move(s)); !r) return r;
  }
  return {};
}

std::int64_t available_memory_mib() {
  std::ifstream in("/proc/meminfo");
  std::string key;
  std::int64_t kib = 0;
  std::string unit;
  while (in >> key >> kib >> unit) {
    if (key == "MemAvailable:") return kib / 1024;
  }
  return 0;
}

std::int64_t heap_mib(const settings::Store& store, std::int64_t available_mib) {
  if (const std::int64_t set = store.get(keys::heap); set > 0) return set;
  return std::clamp<std::int64_t>(available_mib / 4, 1024, 8192);
}

Result<Command> import_command(const ghidra_env::Install& install, const ImportRequest& r, std::int64_t heap,
                               const std::filesystem::path& log_file, const std::optional<std::filesystem::path>& java_home) {
  if (r.files.empty()) return fail(Errc::InvalidArgument, "nothing to import");
  if (!r.folder.starts_with('/')) return fail(Errc::InvalidArgument, "the destination must be a project path: " + r.folder);
  Command c;
  c.program = install.root / "support" / "analyzeHeadless";
  // <project dir> <project name>[/<folder>]: analyzeHeadless's destination syntax.
  c.args = {r.project.dir.string(), r.project.name + (r.folder == "/" ? std::string() : r.folder), "-import"};
  for (const auto& f : r.files) c.args.push_back(f.string());
  if (!r.analyze) c.args.push_back("-noanalysis");
  if (!r.language.empty()) {
    c.args.insert(c.args.end(), {"-processor", r.language});
    if (!r.compiler_spec.empty()) c.args.insert(c.args.end(), {"-cspec", r.compiler_spec});
  }
  if (!r.loader.empty()) c.args.insert(c.args.end(), {"-loader", r.loader});
  c.args.insert(c.args.end(), {"-log", log_file.string()});
  c.env.emplace_back("GHIDRA_HEADLESS_MAXMEM", std::to_string(heap) + "M");
  if (java_home) c.env.emplace_back("JAVA_HOME", java_home->string());
  return c;
}

Result<Command> upgrade_command(const ghidra_env::Install& install, const project::Locator& project, std::string_view path,
                                std::int64_t heap, const std::filesystem::path& log_file, const std::optional<std::filesystem::path>& java_home) {
  const std::size_t slash = path.rfind('/');
  if (!path.starts_with('/') || slash == std::string_view::npos || slash + 1 == path.size()) {
    return fail(Errc::InvalidArgument, "not a project path: " + std::string(path));
  }
  Command c;
  c.program = install.root / "support" / "analyzeHeadless";
  const std::string folder(path.substr(0, slash));
  c.args = {project.dir.string(), project.name + folder, "-process", std::string(path.substr(slash + 1)), "-noanalysis", "-log", log_file.string()};
  c.env.emplace_back("GHIDRA_HEADLESS_MAXMEM", std::to_string(heap) + "M");
  if (java_home) c.env.emplace_back("JAVA_HOME", java_home->string());
  return c;
}

Result<Command> analyze_command(const ghidra_env::Install& install, const project::Locator& project, std::string_view path, const std::filesystem::path& script_dir,
                                const std::filesystem::path& off_file, std::int64_t heap, const std::filesystem::path& log_file, const std::optional<std::filesystem::path>& java_home) {
  auto c = upgrade_command(install, project, path, heap, log_file, java_home);
  if (!c) return c;
  std::erase(c->args, std::string("-noanalysis"));
  c->args.insert(c->args.end(), {"-scriptPath", script_dir.string(), "-preScript", "GeryonAnalyzers.java", "off=" + off_file.string()});
  return c;
}

Result<void> write_analyzers_script(const std::filesystem::path& dir) {
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return fail(Errc::Io, "can't make " + dir.string() + ": " + ec.message());
  std::ofstream out(dir / "GeryonAnalyzers.java", std::ios::trunc);
  out << R"java(// Turns off the analyzers a file names, one to a line: what Geryon does itself, or leaves for later.
//@category Geryon

import java.nio.file.Files;
import java.nio.file.Path;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.framework.options.Options;
import ghidra.program.model.listing.Program;

public class GeryonAnalyzers extends GhidraScript {
	@Override
	public void run() throws Exception {
		String file = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("off=")) {
				file = arg.substring(4);
			}
		}
		AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
		manager.registerOptions();
		Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
		for (String name : Files.readAllLines(Path.of(file))) {
			if (options.contains(name)) {
				options.setBoolean(name, false);
			}
		}
	}
}
)java";
  if (!out) return fail(Errc::Io, "can't write the analyzers script in " + dir.string());
  return {};
}

Result<Command> language_command(const ghidra_env::Install& install, const project::Locator& project, std::string_view path,
                                 const std::filesystem::path& script_dir, std::string_view language, std::string_view compiler, std::int64_t heap,
                                 const std::filesystem::path& log_file, const std::optional<std::filesystem::path>& java_home) {
  if (language.empty() || compiler.empty()) return fail(Errc::InvalidArgument, "a language and a compiler spec are both needed");
  auto c = upgrade_command(install, project, path, heap, log_file, java_home);
  if (!c) return c;
  c->args.insert(c->args.end(), {"-scriptPath", script_dir.string(), "-preScript", "GeryonSetLanguage.java", "language=" + std::string(language),
                                 "compiler=" + std::string(compiler)});
  return c;
}

Result<void> write_language_script(const std::filesystem::path& dir) {
  std::error_code ec;
  std::filesystem::create_directories(dir, ec);
  if (ec) return fail(Errc::Io, "can't make " + dir.string() + ": " + ec.message());
  std::ofstream out(dir / "GeryonSetLanguage.java", std::ios::trunc);
  out << R"java(// Sets a program's language and compiler spec, as Set Language does (LanguageProviderPlugin): the
// translation Ghidra's own, for Geryon's Set Language. The headless run saves it.
//@category Geryon

import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;

public class GeryonSetLanguage extends GhidraScript {
	@Override
	public void run() throws Exception {
		String language = null;
		String compiler = null;
		for (String arg : getScriptArgs()) {
			if (arg.startsWith("language=")) {
				language = arg.substring(9);
			}
			else if (arg.startsWith("compiler=")) {
				compiler = arg.substring(9);
			}
		}
		if (language == null || compiler == null) {
			throw new IllegalArgumentException("GeryonSetLanguage: language= and compiler= are both needed");
		}
		Language lang = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(language));
		((ProgramDB) currentProgram).setLanguage(lang, new CompilerSpecID(compiler), false, monitor);
		println("GERYON-LANGUAGE " + currentProgram.getLanguageID() + " " + currentProgram.getCompilerSpec().getCompilerSpecID());
	}
}
)java";
  if (!out) return fail(Errc::Io, "can't write the language script in " + dir.string());
  return {};
}

namespace {

/// A log line without its level prefix ("INFO  ") and logger suffix (" (HeadlessAnalyzer)").
std::string_view message(std::string_view line) {
  while (!line.empty() && (line.back() == ' ' || line.back() == '\r' || line.back() == '\n')) line.remove_suffix(1);
  for (std::string_view level : {"INFO ", "WARN ", "ERROR ", "DEBUG "}) {
    if (line.starts_with(level)) {
      line.remove_prefix(level.size());
      break;
    }
  }
  while (!line.empty() && line.front() == ' ') line.remove_prefix(1);
  if (line.ends_with(")")) {
    if (const auto open = line.rfind(" ("); open != std::string_view::npos && line.find(' ', open + 2) == std::string_view::npos) {
      line = line.substr(0, open);  // " (HeadlessAnalyzer)", a single word
    }
  }
  return line;
}

std::string rest_after(std::string_view text, std::string_view marker) {
  std::string_view rest = text.substr(marker.size());
  while (!rest.empty() && rest.front() == ' ') rest.remove_prefix(1);
  return std::string(rest);
}

}  // namespace

OutputLine classify(std::string_view line) {
  // HeadlessAnalyzer's messages (HeadlessAnalyzer.java), e.g.
  //   INFO  IMPORTING: file:///home/me/fw.bin (HeadlessAnalyzer)
  //   INFO  REPORT: Save succeeded for: /fw.bin (Proj:/fw.bin) (HeadlessAnalyzer)
  const std::string_view m = message(line);
  using K = OutputLine::Kind;
  if (m.starts_with("IMPORTING: ")) {
    std::string subject = rest_after(m, "IMPORTING:");
    if (subject.starts_with("Loaded ")) return {};
    if (subject.starts_with("file://")) subject.erase(0, 7);
    return {K::Importing, subject};
  }
  if (m.starts_with("ANALYZING all memory and code:")) {
    std::string subject = rest_after(m, "ANALYZING all memory and code:");
    if (subject.starts_with("file://")) subject.erase(0, 7);
    return {K::Analyzing, subject};
  }
  if (m.starts_with("REPORT: Save succeeded for:")) {
    std::string subject = rest_after(m, "REPORT: Save succeeded for:");
    if (const auto open = subject.rfind(" ("); open != std::string::npos) subject.resize(open);
    return {K::Saved, subject};
  }
  if (m.starts_with("REPORT: Save succeeded for processed file:")) return {K::Saved, rest_after(m, "REPORT: Save succeeded for processed file:")};
  for (std::string_view failed : {"REPORT: Save failed for:", "REPORT: Found conflicting program file in project:",
                                   "REPORT: Error: No memory blocks were defined for file", "REPORT: Analysis timed out"}) {
    if (m.starts_with(failed)) return {K::Failed, rest_after(m, failed)};
  }
  if (m.starts_with("The ProgramLoader could not successfully load")) {
    return {K::Failed, rest_after(m, "The ProgramLoader could not successfully load")};
  }
  if (line.starts_with("ERROR ")) return {K::Error, std::string(m)};
  return {};
}

}  // namespace geryon::fallback
