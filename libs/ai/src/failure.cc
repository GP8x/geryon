#include "geryon/ai/failure.hh"

#include <algorithm>
#include <cctype>
#include <initializer_list>
#include <string>

namespace geryon::ai {

FailureKind failure_kind(std::string_view message) {
  std::string said(message);
  std::ranges::transform(said, said.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  const auto has = [&](std::initializer_list<std::string_view> words) { return std::ranges::any_of(words, [&](std::string_view w) { return said.find(w) != std::string::npos; }); };
  int status = 0;
  if (const std::size_t at = said.find("http "); at != std::string::npos) {
    for (std::size_t i = at + 5; i < said.size() && i < at + 8 && std::isdigit(static_cast<unsigned char>(said[i])) != 0; ++i) status = status * 10 + (said[i] - '0');
  }
  if (has({"cut off at its limit"})) return FailureKind::CutOff;
  // A server says a prompt is too long with a 400 of its own words.
  if (status == 413 || has({"context length", "context window", "maximum context", "context_length", "too many tokens", "prompt is too long"})) return FailureKind::TooLong;
  if (status == 401 || status == 403) return FailureKind::KeyRefused;
  if (status == 404) return FailureKind::NoModel;
  if (status == 429) return FailureKind::RateLimited;
  if (status >= 500) return FailureKind::Unavailable;
  if (status == 0 && has({"could not resolve", "couldn't resolve", "failed to connect", "could not connect", "couldn't connect", "connection refused", "timed out", "timeout was reached",
                          "no route to host", "network is unreachable", "connection reset"})) {
    return FailureKind::Unreachable;
  }
  return FailureKind::Other;
}

}  // namespace geryon::ai
