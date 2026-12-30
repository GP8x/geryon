#include "geryon/cparse/parse_job.hh"

#include "geryon/cparse/standard.hh"

#include <algorithm>
#include <system_error>
#include <utility>

#include "geryon/edit/editor.hh"
#include "geryon/edit/type_maker.hh"
#include "geryon/program/data_types.hh"

namespace geryon::cparse {

std::string_view mode_name(ParseMode mode) { return mode == ParseMode::Standard ? "standard" : "ghidra"; }

std::optional<ParseMode> mode_named(std::string_view name) {
  if (name == "ghidra") return ParseMode::Ghidra;
  if (name == "standard") return ParseMode::Standard;
  return std::nullopt;
}

Result<PathMap> path_map(std::string_view text) {
  const auto eq = text.find('=');
  if (eq == std::string_view::npos || eq == 0) return fail(Errc::InvalidArgument, "a path map is FROM=TO: " + std::string(text));
  return PathMap{std::string(text.substr(0, eq)), std::string(text.substr(eq + 1))};
}

std::string remap(const std::vector<PathMap>& maps, std::string_view path) {
  for (const PathMap& m : maps) {
    if (path.starts_with(m.from)) return m.to + std::string(path.substr(m.from.size()));
  }
  return std::string(path);
}

ResolvedJob resolve(const ParseJob& job) {
  ResolvedJob out;
  for (const auto& f : job.profile.files) out.files.push_back(remap(job.maps, f));
  out.files.insert(out.files.end(), job.more_files.begin(), job.more_files.end());
  for (const auto& i : job.profile.include_paths) out.include_paths.push_back(remap(job.maps, i));
  out.include_paths.insert(out.include_paths.end(), job.more_include_paths.begin(), job.more_include_paths.end());
  // The options' -I lines are include paths too (the Mac profiles give theirs so).
  const std::string& options = job.profile.options;
  for (std::size_t at = 0; at < options.size();) {
    const auto nl = options.find('\n', at);
    std::string line = options.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
    at = nl == std::string::npos ? options.size() : nl + 1;
    if (line.starts_with("-I")) line = "-I" + remap(job.maps, std::string_view(line).substr(2));
    out.options += line + "\n";
  }
  for (const auto& o : job.more_options) out.options += o + "\n";
  return out;
}

std::vector<MissingPath> missing_paths(const ParseJob& job) {
  const ResolvedJob r = resolve(job);
  std::vector<std::string> dirs = r.include_paths;
  for (std::size_t at = 0; at < r.options.size();) {
    const auto nl = r.options.find('\n', at);
    const std::string line = r.options.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
    at = nl == std::string::npos ? r.options.size() : nl + 1;
    if (line.starts_with("-I") && line.size() > 2) dirs.push_back(line.substr(2));
  }
  std::error_code ec;
  const auto there = [&](const std::filesystem::path& p) { return std::filesystem::exists(p, ec); };
  std::vector<MissingPath> out;
  std::vector<std::string> given_files = job.profile.files;
  given_files.insert(given_files.end(), job.more_files.begin(), job.more_files.end());
  for (std::size_t i = 0; i < r.files.size(); ++i) {
    const std::string& f = r.files[i];
    const auto first = f.find_first_not_of(" \t");
    if (first == std::string::npos || f[first] == '#') continue;
    const std::filesystem::path p(f);
    bool found = there(p.is_absolute() ? p : job.working_dir / p);
    for (const std::string& d : dirs) {
      if (found || p.is_absolute()) break;
      found = there(std::filesystem::path(d) / p);
    }
    if (!found) out.push_back({false, given_files[i], f});
  }
  std::vector<std::string> given_dirs = job.profile.include_paths;
  given_dirs.insert(given_dirs.end(), job.more_include_paths.begin(), job.more_include_paths.end());
  for (std::size_t i = 0; i < r.include_paths.size(); ++i) {
    if (!std::filesystem::is_directory(r.include_paths[i], ec)) out.push_back({true, given_dirs[i], r.include_paths[i]});
  }
  // The options' -I paths, as given and as mapped.
  for (std::size_t at = 0; at < job.profile.options.size();) {
    const auto nl = job.profile.options.find('\n', at);
    const std::string line = job.profile.options.substr(at, nl == std::string::npos ? std::string::npos : nl - at);
    at = nl == std::string::npos ? job.profile.options.size() : nl + 1;
    if (!line.starts_with("-I") || line.size() <= 2) continue;
    const std::string mapped = remap(job.maps, std::string_view(line).substr(2));
    if (!std::filesystem::is_directory(mapped, ec)) out.push_back({true, line.substr(2), mapped});
  }
  return out;
}

std::map<std::string, std::size_t> count_types(const program::DataTypeManager& types) {
  std::map<std::string, std::size_t> out;
  for (const program::DataTypeRecord& t : types.all()) {
    switch (t.kind) {
      case program::TypeKind::Builtin: ++out["built-in"]; break;
      case program::TypeKind::Composite: ++out[t.is_union ? "union" : "structure"]; break;
      case program::TypeKind::Array: ++out["array"]; break;
      case program::TypeKind::Pointer: ++out["pointer"]; break;
      case program::TypeKind::Typedef: ++out["typedef"]; break;
      case program::TypeKind::FunctionDef: ++out["function definition"]; break;
      case program::TypeKind::Enum: ++out["enum"]; break;
      default: break;
    }
  }
  return out;
}

Result<ParseOutcome> parse_in_step(edit::Editor& editor, const ParseJob& job, std::string_view name, const ParseMonitor* monitor) {
  if (job.mode == ParseMode::Standard) return standard_parse_in_step(editor, job, monitor);
  const ResolvedJob resolved = resolve(job);
  edit::TypeMaker maker(editor);
  auto parsed = parse_header_files(maker, resolved.files, resolved.include_paths, parse_options(resolved.options), job.working_dir, name, monitor);
  maker.release();
  if (!parsed) return std::unexpected(parsed.error());
  ParseOutcome out;
  out.mode = job.mode;
  out.preprocessed = parsed->cpp.succeeded;
  out.ok = parsed->cpp.succeeded && parsed->c_succeeded && !parsed->thrown;
  out.cpp_messages = std::move(parsed->cpp.messages);
  out.c_messages = std::move(parsed->c_messages);
  out.thrown = std::move(parsed->thrown);
  out.output = std::move(parsed->cpp.output);
  return out;
}

Result<ParseOutcome> parse_into(edit::Editor& editor, const ParseJob& job, std::string_view name, const ParseMonitor* monitor) {
  const auto before = count_types(editor.types());
  ParseOutcome out;
  auto stepped = editor.step("Parse C Source", [&]() -> Result<void> {
    auto parsed = parse_in_step(editor, job, name, monitor);
    if (!parsed) return std::unexpected(parsed.error());
    out = std::move(*parsed);
    return {};
  });
  if (!stepped) return std::unexpected(stepped.error());
  for (const auto& [kind, n] : count_types(editor.types())) {
    const auto was = before.find(kind);
    const std::size_t had = was == before.end() ? 0 : was->second;
    if (n > had) out.made[kind] = n - had;
  }
  out.count = editor.types().listed().size();
  return out;
}

}  // namespace geryon::cparse
