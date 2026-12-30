#pragma once

#include <cstddef>
#include <string_view>

namespace geryon::ai::detail {

/// A built-in prompt, from libs/ai/prompts/ (tools/build/embed_prompts.py).
struct EmbeddedPrompt {
  std::string_view name;
  std::string_view text;
};

extern const EmbeddedPrompt kEmbeddedPrompts[];
extern const std::size_t kEmbeddedPromptCount;

}  // namespace geryon::ai::detail
