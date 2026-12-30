#include "geryon/ai/transport.hh"

#include <curl/curl.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <future>
#include <map>
#include <mutex>
#include <thread>

namespace geryon::ai {

namespace {

/// One request on its way, owned by the transport's thread once it has begun.
struct Transfer {
  Transport::Ticket ticket = 0;
  HttpRequest request;
  Transport::OnData on_data;
  Transport::OnDone on_done;
  CURL* easy = nullptr;
  curl_slist* headers = nullptr;
  HttpResponse response;
  bool status_known = false;
  bool deliver = true;  ///< the body goes to on_data: not for an error's
  char error[CURL_ERROR_SIZE] = {};
};

std::size_t write_body(char* data, std::size_t size, std::size_t count, void* user) {
  auto* t = static_cast<Transfer*>(user);
  const std::size_t n = size * count;
  if (!t->status_known) {
    long status = 0;
    curl_easy_getinfo(t->easy, CURLINFO_RESPONSE_CODE, &status);
    t->status_known = true;
    t->deliver = t->on_data != nullptr && status < 400;
  }
  if (t->deliver) {
    t->on_data(std::string_view(data, n));
  } else {
    t->response.body.append(data, n);
  }
  return n;
}

std::size_t write_header(char* data, std::size_t size, std::size_t count, void* user) {
  auto* t = static_cast<Transfer*>(user);
  const std::size_t n = size * count;
  std::string_view line(data, n);
  // Another status line (after a 100 Continue) starts the headers again.
  if (line.starts_with("HTTP/")) {
    t->response.headers.clear();
    return n;
  }
  const std::size_t colon = line.find(':');
  if (colon == std::string_view::npos) return n;
  std::string name(line.substr(0, colon));
  std::ranges::transform(name, name.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  std::string_view value = line.substr(colon + 1);
  while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
  while (!value.empty() && (value.back() == '\r' || value.back() == '\n' || value.back() == ' ')) value.remove_suffix(1);
  t->response.headers.emplace_back(std::move(name), std::string(value));
  return n;
}

void global_init() {
  static std::once_flag once;
  std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

}  // namespace

std::string HttpResponse::header(std::string_view name) const {
  for (const auto& [k, v] : headers) {
    if (std::ranges::equal(k, name, [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b)); })) {
      return v;
    }
  }
  return {};
}

struct Transport::State {
  std::mutex mutex;
  std::vector<std::unique_ptr<Transfer>> incoming;  ///< under mutex: not begun
  std::vector<Ticket> canceled;                    ///< under mutex
  bool stopping = false;                            ///< under mutex
  std::atomic<Ticket> next{1};
  CURLM* multi = nullptr;
  std::thread thread;
  // The thread's own.
  std::vector<std::unique_ptr<Transfer>> waiting;  ///< begun, not sent until their time
  std::map<CURL*, std::unique_ptr<Transfer>> running;

  void main();
  void begin(std::unique_ptr<Transfer> t);
  void send(std::unique_ptr<Transfer> t);
  void finish(std::unique_ptr<Transfer> t, Result<HttpResponse> result);
  void cancel_now(Ticket ticket);
};

void Transport::State::begin(std::unique_ptr<Transfer> t) {
  if (t->request.not_before > std::chrono::steady_clock::now()) {
    waiting.push_back(std::move(t));
    return;
  }
  send(std::move(t));
}

void Transport::State::send(std::unique_ptr<Transfer> t) {
  CURL* e = curl_easy_init();
  if (e == nullptr) return finish(std::move(t), fail(Errc::Internal, "libcurl couldn't make a handle"));
  t->easy = e;
  const HttpRequest& r = t->request;
  curl_easy_setopt(e, CURLOPT_URL, r.url.c_str());
  curl_easy_setopt(e, CURLOPT_PROTOCOLS_STR, "http,https");
  if (r.method == "POST") {
    curl_easy_setopt(e, CURLOPT_POST, 1L);
    curl_easy_setopt(e, CURLOPT_POSTFIELDS, r.body.data());
    curl_easy_setopt(e, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(r.body.size()));
  } else {
    curl_easy_setopt(e, CURLOPT_HTTPGET, 1L);
  }
  for (const std::string& h : r.headers) t->headers = curl_slist_append(t->headers, h.c_str());
  // An empty Expect: no 100-continue round trip before a body.
  t->headers = curl_slist_append(t->headers, "Expect:");
  curl_easy_setopt(e, CURLOPT_HTTPHEADER, t->headers);
  curl_easy_setopt(e, CURLOPT_WRITEFUNCTION, write_body);
  curl_easy_setopt(e, CURLOPT_WRITEDATA, t.get());
  curl_easy_setopt(e, CURLOPT_HEADERFUNCTION, write_header);
  curl_easy_setopt(e, CURLOPT_HEADERDATA, t.get());
  curl_easy_setopt(e, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2TLS));
  curl_easy_setopt(e, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(r.connect_timeout.count()));
  // Nothing for idle_timeout: given up.
  curl_easy_setopt(e, CURLOPT_LOW_SPEED_LIMIT, 1L);
  curl_easy_setopt(e, CURLOPT_LOW_SPEED_TIME, std::max(1L, static_cast<long>(r.idle_timeout.count() / 1000)));
  curl_easy_setopt(e, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(e, CURLOPT_ACCEPT_ENCODING, "");
  curl_easy_setopt(e, CURLOPT_FOLLOWLOCATION, 0L);  // an endpoint that redirects is told so, not followed
  curl_easy_setopt(e, CURLOPT_ERRORBUFFER, t->error);
  curl_easy_setopt(e, CURLOPT_PRIVATE, t.get());
  if (curl_multi_add_handle(multi, e) != CURLM_OK) return finish(std::move(t), fail(Errc::Internal, "libcurl couldn't take the request"));
  running.emplace(e, std::move(t));
}

void Transport::State::finish(std::unique_ptr<Transfer> t, Result<HttpResponse> result) {
  if (t->easy != nullptr) {
    curl_multi_remove_handle(multi, t->easy);
    curl_easy_cleanup(t->easy);
    t->easy = nullptr;
  }
  if (t->headers != nullptr) {
    curl_slist_free_all(t->headers);
    t->headers = nullptr;
  }
  if (t->on_done) t->on_done(std::move(result));
}

void Transport::State::cancel_now(Ticket ticket) {
  for (auto it = waiting.begin(); it != waiting.end(); ++it) {
    if ((*it)->ticket != ticket) continue;
    std::unique_ptr<Transfer> t = std::move(*it);
    waiting.erase(it);
    return finish(std::move(t), fail(Errc::Canceled, "canceled"));
  }
  for (auto it = running.begin(); it != running.end(); ++it) {
    if (it->second->ticket != ticket) continue;
    std::unique_ptr<Transfer> t = std::move(it->second);
    running.erase(it);
    return finish(std::move(t), fail(Errc::Canceled, "canceled"));
  }
}

void Transport::State::main() {
  for (;;) {
    std::vector<std::unique_ptr<Transfer>> fresh;
    std::vector<Ticket> stop;
    bool done = false;
    {
      std::lock_guard lock(mutex);
      fresh.swap(incoming);
      stop.swap(canceled);
      done = stopping;
    }
    for (auto& t : fresh) begin(std::move(t));
    for (const Ticket ticket : stop) cancel_now(ticket);
    if (done) break;
    // Those whose time has come.
    const auto now = std::chrono::steady_clock::now();
    std::vector<std::unique_ptr<Transfer>> due;
    for (auto it = waiting.begin(); it != waiting.end();) {
      if ((*it)->request.not_before <= now) {
        due.push_back(std::move(*it));
        it = waiting.erase(it);
      } else {
        ++it;
      }
    }
    for (auto& t : due) send(std::move(t));
    int still = 0;
    curl_multi_perform(multi, &still);
    int left = 0;
    while (CURLMsg* message = curl_multi_info_read(multi, &left)) {
      if (message->msg != CURLMSG_DONE) continue;
      CURL* easy = message->easy_handle;
      const CURLcode code = message->data.result;
      auto it = running.find(easy);
      if (it == running.end()) continue;
      std::unique_ptr<Transfer> t = std::move(it->second);
      running.erase(it);
      if (code == CURLE_OK) {
        curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &t->response.status);
        HttpResponse response = std::move(t->response);
        finish(std::move(t), std::move(response));
      } else {
        const std::string why = t->error[0] != '\0' ? std::string(t->error) : std::string(curl_easy_strerror(code));
        finish(std::move(t), fail(Errc::Io, why));
      }
    }
    // Until something happens, a waiting request's time comes, or a second goes by.
    int wait_ms = 1000;
    for (const auto& t : waiting) {
      const auto until = std::chrono::duration_cast<std::chrono::milliseconds>(t->request.not_before - std::chrono::steady_clock::now()).count();
      wait_ms = static_cast<int>(std::clamp<long long>(until, 0, wait_ms));
    }
    curl_multi_poll(multi, nullptr, 0, wait_ms, nullptr);
  }
  // Going: what is left is canceled.
  std::vector<Ticket> left;
  for (const auto& t : waiting) left.push_back(t->ticket);
  for (const auto& [easy, t] : running) left.push_back(t->ticket);
  for (const Ticket ticket : left) cancel_now(ticket);
}

Transport& Transport::shared() {
  // Never destroyed: callbacks of requests still going at the end would reach what has gone.
  static Transport* const transport = new Transport;
  return *transport;
}

Transport::Transport() : state_(std::make_unique<State>()) {
  global_init();
  state_->multi = curl_multi_init();
  state_->thread = std::thread([state = state_.get()] { state->main(); });
}

Transport::~Transport() {
  {
    std::lock_guard lock(state_->mutex);
    state_->stopping = true;
  }
  curl_multi_wakeup(state_->multi);
  if (state_->thread.joinable()) state_->thread.join();
  curl_multi_cleanup(state_->multi);
}

Transport::Ticket Transport::start(HttpRequest request, OnData on_data, OnDone on_done) {
  auto t = std::make_unique<Transfer>();
  const Ticket ticket = state_->next.fetch_add(1);
  t->ticket = ticket;
  t->request = std::move(request);
  t->on_data = std::move(on_data);
  t->on_done = std::move(on_done);
  bool stopped = false;
  {
    std::lock_guard lock(state_->mutex);
    stopped = state_->stopping;
    if (!stopped) state_->incoming.push_back(std::move(t));
  }
  if (stopped) {
    if (t->on_done) t->on_done(fail(Errc::Canceled, "the transport has stopped"));
    return ticket;
  }
  curl_multi_wakeup(state_->multi);
  return ticket;
}

void Transport::cancel(Ticket ticket) {
  {
    std::lock_guard lock(state_->mutex);
    state_->canceled.push_back(ticket);
  }
  curl_multi_wakeup(state_->multi);
}

Result<HttpResponse> Transport::perform(HttpRequest request) {
  auto promise = std::make_shared<std::promise<Result<HttpResponse>>>();
  auto future = promise->get_future();
  start(std::move(request), nullptr, [promise](Result<HttpResponse> r) { promise->set_value(std::move(r)); });
  return future.get();
}

}  // namespace geryon::ai
