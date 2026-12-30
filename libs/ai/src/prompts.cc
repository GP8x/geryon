#include "geryon/ai/prompts.hh"

#include <algorithm>
#include <array>
#include <format>
#include <fstream>
#include <sstream>
#include <system_error>
#include <utility>

#include "embedded_prompts.hh"
#include "geryon/base/paths.hh"

namespace geryon::ai {

namespace {

/// Prompts renamed, by the names they had: {former, current}. A user's or a project's file under
/// the former name still takes the place of the built-in one.
constexpr std::array<std::pair<std::string_view, std::string_view>, 1> kFormerNames = {{{"summarise", "summarize"}}};

std::string_view current_name(std::string_view name) {
  for (const auto& [former, current] : kFormerNames) {
    if (name == former) return current;
  }
  return name;
}

}  // namespace

std::string_view origin_name(Prompt::Origin origin) {
  switch (origin) {
    case Prompt::Origin::BuiltIn:
      return "built-in";
    case Prompt::Origin::User:
      return "user";
    case Prompt::Origin::Project:
      return "project";
  }
  return "built-in";
}

const std::vector<Prompt>& builtin_prompts() {
  static const std::vector<Prompt> all = [] {
    std::vector<Prompt> out;
    for (std::size_t i = 0; i < detail::kEmbeddedPromptCount; ++i) {
      out.push_back({std::string(detail::kEmbeddedPrompts[i].name), std::string(detail::kEmbeddedPrompts[i].text), Prompt::Origin::BuiltIn, {}});
    }
    return out;
  }();
  return all;
}

std::filesystem::path user_prompts_dir() { return paths::user_config_dir() / "prompts"; }

std::filesystem::path project_prompts_dir(const std::filesystem::path& sidecar) { return sidecar.empty() ? std::filesystem::path() : sidecar / "prompts"; }

Prompts::Prompts(std::filesystem::path user_dir, std::filesystem::path project_dir) {
  for (const Prompt& p : builtin_prompts()) {
    auto parsed = Template::parse(p.text, p.name);
    // The built-in ones are checked by the tests; one that didn't parse would be left out.
    if (!parsed) {
      problems_.push_back(parsed.error().message);
      continue;
    }
    entries_[p.name] = {p, std::make_unique<Template>(std::move(*parsed))};
  }
  read_dir(user_dir, Prompt::Origin::User);
  read_dir(project_dir, Prompt::Origin::Project);
}

void Prompts::read_dir(const std::filesystem::path& dir, Prompt::Origin origin) {
  std::error_code ec;
  if (dir.empty() || !std::filesystem::is_directory(dir, ec)) return;
  std::vector<std::filesystem::path> files;
  for (const auto& e : std::filesystem::directory_iterator(dir, ec)) {
    if (e.path().extension() == ".mustache" && e.is_regular_file(ec)) files.push_back(e.path());
  }
  std::ranges::sort(files);
  for (const std::filesystem::path& file : files) {
    const std::string stem = file.stem().string(), name(current_name(stem));
    // A file under a former name stands for the prompt, unless one under its name is there too.
    if (name != stem && std::ranges::binary_search(files, dir / (name + ".mustache"))) continue;
    std::ifstream in(file, std::ios::binary);
    std::stringstream text;
    text << in.rdbuf();
    if (!in.good() && !in.eof()) {
      problems_.push_back(std::format("{}: can't be read", file.string()));
      continue;
    }
    auto parsed = Template::parse(text.str(), name);
    if (!parsed) {
      problems_.push_back(std::format("{}: {}", file.string(), parsed.error().message));
      continue;
    }
    entries_[name] = {{name, text.str(), origin, file}, std::make_unique<Template>(std::move(*parsed))};
  }
}

std::vector<const Prompt*> Prompts::list() const {
  std::vector<const Prompt*> out;
  for (const auto& [name, e] : entries_) out.push_back(&e.prompt);
  return out;
}

const Prompt* Prompts::find(std::string_view name) const {
  const auto it = entries_.find(current_name(name));
  return it == entries_.end() ? nullptr : &it->second.prompt;
}

const Template* Prompts::parsed(std::string_view name) const {
  // By a former name too: a user's template may still include it as a partial so.
  const auto it = entries_.find(current_name(name));
  return it == entries_.end() ? nullptr : it->second.parsed.get();
}

Result<std::string> Prompts::render(std::string_view name, const nlohmann::json& context) const {
  const Template* t = parsed(name);
  if (t == nullptr) return fail(Errc::NotFound, std::format("there's no prompt {}", name));
  return t->render(context, [this](std::string_view partial) { return parsed(partial); });
}

Result<nlohmann::json> Prompts::messages(std::string_view name, const nlohmann::json& context) const {
  const Template* t = parsed(name);
  if (t == nullptr) return fail(Errc::NotFound, std::format("there's no prompt {}", name));
  return t->render_messages(context, [this](std::string_view partial) { return parsed(partial); });
}

}  // namespace geryon::ai
