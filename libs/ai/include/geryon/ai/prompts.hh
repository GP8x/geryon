#pragma once

#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include "geryon/ai/template.hh"
#include "geryon/base/error.hh"

namespace geryon::ai {

/// A prompt template by name: built in, or a file `<name>.mustache` in the user's
/// prompts directory or a project's, which hides the one before it. A prompt renamed is still
/// found, and still hidden by a file, under the name it had.
struct Prompt {
  enum class Origin { BuiltIn, User, Project };
  std::string name;
  std::string text;
  Origin origin = Origin::BuiltIn;
  std::filesystem::path file;  ///< where it was read from: none for a built-in one
};

[[nodiscard]] std::string_view origin_name(Prompt::Origin origin);

/// The built-in prompts, as Geryon ships them.
[[nodiscard]] const std::vector<Prompt>& builtin_prompts();
/// `~/.config/geryon/prompts`.
[[nodiscard]] std::filesystem::path user_prompts_dir();
/// A project's own, in its sidecar.
[[nodiscard]] std::filesystem::path project_prompts_dir(const std::filesystem::path& sidecar);

/// The prompts in effect: a project's over the user's over the built-in ones. Read when made;
/// make another to see files changed since.
class Prompts {
 public:
  /// `project_dir` empty: no project's. A file that can't be read, or isn't a template, is kept
  /// as a problem and the prompt it would have hidden is used.
  explicit Prompts(std::filesystem::path user_dir = user_prompts_dir(), std::filesystem::path project_dir = {});

  /// Every prompt in effect, by name.
  [[nodiscard]] std::vector<const Prompt*> list() const;
  [[nodiscard]] const Prompt* find(std::string_view name) const;
  /// A prompt as a template, its partials found the same way.
  [[nodiscard]] Result<std::string> render(std::string_view name, const nlohmann::json& context) const;
  /// The same as chat messages (Template::render_messages).
  [[nodiscard]] Result<nlohmann::json> messages(std::string_view name, const nlohmann::json& context) const;
  /// Files that weren't used, and why.
  [[nodiscard]] const std::vector<std::string>& problems() const { return problems_; }

 private:
  struct Entry {
    Prompt prompt;
    std::unique_ptr<Template> parsed;
  };
  void read_dir(const std::filesystem::path& dir, Prompt::Origin origin);
  [[nodiscard]] const Template* parsed(std::string_view name) const;

  std::map<std::string, Entry, std::less<>> entries_;
  std::vector<std::string> problems_;
};

}  // namespace geryon::ai
