#include "geryon/ai/sse.hh"

namespace geryon::ai {

void SseParser::feed(std::string_view bytes) {
  for (const char c : bytes) {
    // A line ends with CR, LF or CR LF.
    if (after_cr_) {
      after_cr_ = false;
      if (c == '\n') continue;
    }
    if (c == '\r' || c == '\n') {
      after_cr_ = c == '\r';
      line(pending_);
      pending_.clear();
      continue;
    }
    pending_.push_back(c);
  }
}

void SseParser::finish() {
  if (!pending_.empty()) {
    line(pending_);
    pending_.clear();
  }
  dispatch();
}

void SseParser::line(std::string_view text) {
  if (text.empty()) {
    dispatch();
    return;
  }
  if (text.front() == ':') return;  // a comment: a keep-alive
  const std::size_t colon = text.find(':');
  std::string_view field = text.substr(0, colon);
  std::string_view value = colon == std::string_view::npos ? std::string_view() : text.substr(colon + 1);
  if (!value.empty() && value.front() == ' ') value.remove_prefix(1);
  if (field == "data") {
    if (has_data_) data_.push_back('\n');
    data_.append(value);
    has_data_ = true;
  } else if (field == "event") {
    event_.assign(value);
  }
  // id and retry say nothing a chat completion needs.
}

void SseParser::dispatch() {
  if (has_data_) on_event_(event_.empty() ? std::string_view("message") : std::string_view(event_), data_);
  event_.clear();
  data_.clear();
  has_data_ = false;
}

}  // namespace geryon::ai
