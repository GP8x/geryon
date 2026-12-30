#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "geryon/base/error.hh"

namespace geryon::ai {

/// An HTTP request of the AI's.
struct HttpRequest {
  std::string method = "POST";  ///< GET or POST
  std::string url;
  std::vector<std::string> headers;  ///< "Name: value"
  std::string body;
  std::chrono::milliseconds connect_timeout{10'000};
  /// Given up when nothing at all comes for this long: a stream's tokens keep it going.
  std::chrono::milliseconds idle_timeout{120'000};
  /// Not sent before this: a retry's wait (a 429's Retry-After).
  std::chrono::steady_clock::time_point not_before{};
};

struct HttpResponse {
  long status = 0;
  std::string body;  ///< what came, unless the caller took it as it came
  std::vector<std::pair<std::string, std::string>> headers;  ///< names lower-cased
  [[nodiscard]] std::string header(std::string_view name) const;
};

/// The process's HTTP client for the AI: libcurl's multi interface on a thread of its own, HTTP/2
/// where TLS offers it, connections kept alive between requests. Callbacks come on its thread.
class Transport {
 public:
  using Ticket = std::uint64_t;
  /// The body's bytes as they come; with none, they are collected into the response. An error's
  /// body (a status of 400 or more) is always collected.
  using OnData = std::function<void(std::string_view bytes)>;
  /// Once, at its end: the status and headers (and the body, if it wasn't taken), or why there's
  /// none: Errc::Io for a failed connection or a timeout, Errc::Canceled for cancel().
  using OnDone = std::function<void(Result<HttpResponse> response)>;

  [[nodiscard]] static Transport& shared();
  Transport();
  ~Transport();
  Transport(const Transport&) = delete;
  Transport& operator=(const Transport&) = delete;

  Ticket start(HttpRequest request, OnData on_data, OnDone on_done);
  /// Stops a request: its on_done is told it was canceled, if it hasn't been told already.
  void cancel(Ticket ticket);
  /// Starts one and waits for it.
  [[nodiscard]] Result<HttpResponse> perform(HttpRequest request);

 private:
  struct State;
  std::unique_ptr<State> state_;
};

}  // namespace geryon::ai
