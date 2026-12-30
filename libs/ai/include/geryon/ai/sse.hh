#pragma once

#include <functional>
#include <string>
#include <string_view>

namespace geryon::ai {

/// Server-sent events (text/event-stream), read as the bytes come, in pieces of any size: each
/// event's name and its data, the data's lines joined with "\n".
class SseParser {
 public:
  using OnEvent = std::function<void(std::string_view event, std::string_view data)>;
  explicit SseParser(OnEvent on_event) : on_event_(std::move(on_event)) {}
  void feed(std::string_view bytes);
  /// The stream ended: an event it didn't end with a blank line is told too.
  void finish();

 private:
  void line(std::string_view text);
  void dispatch();

  OnEvent on_event_;
  std::string pending_;  ///< a line not ended yet
  bool after_cr_ = false;
  std::string event_, data_;
  bool has_data_ = false;
};

}  // namespace geryon::ai
