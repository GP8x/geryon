// MCP's Streamable HTTP binding on the loopback: a small HTTP/1.1 server of its
// own, with no library for it on the host.

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <format>
#include <map>
#include <mutex>
#include <random>
#include <thread>

#include "geryon/base/json_field.hh"
#include "geryon/mcp/transport.hh"

namespace geryon::mcp {

namespace {

using json = nlohmann::json;
using Clock = std::chrono::steady_clock;

struct Request {
  std::string method, target;
  std::map<std::string, std::string> headers;  ///< by lower-case name
  std::string body;
  [[nodiscard]] std::string header(const std::string& name) const {
    const auto it = headers.find(name);
    return it != headers.end() ? it->second : std::string();
  }
  [[nodiscard]] bool has(const std::string& name) const { return headers.contains(name); }
};

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
  return std::string(s);
}

bool send_all(int fd, std::string_view data) {
  while (!data.empty()) {
    const ssize_t n = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    data.remove_prefix(static_cast<std::size_t>(n));
  }
  return true;
}

const char* reason(int status) {
  switch (status) {
    case 200: return "OK";
    case 202: return "Accepted";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 411: return "Length Required";
    case 413: return "Content Too Large";
    case 415: return "Unsupported Media Type";
    default: return "Error";
  }
}

struct Response {
  int status = 200;
  std::string body;  ///< JSON, or nothing
  std::vector<std::pair<std::string, std::string>> headers;
  bool close = false;
};

bool write_response(int fd, const Response& r) {
  std::string out = std::format("HTTP/1.1 {} {}\r\n", r.status, reason(r.status));
  if (!r.body.empty()) out += "Content-Type: application/json\r\n";
  out += std::format("Content-Length: {}\r\n", r.body.size());
  for (const auto& [name, value] : r.headers) out += name + ": " + value + "\r\n";
  out += r.close ? "Connection: close\r\n" : "Connection: keep-alive\r\n";
  out += "\r\n";
  out += r.body;
  return send_all(fd, out);
}

Response json_response(int status, const json& message) { return {status, message.dump(-1, ' ', false, json::error_handler_t::replace), {}, false}; }

/// Reads one request, keeping what comes after it. Nothing at a clean end of the connection.
Result<std::optional<Request>> read_request(int fd, std::string& buffer, std::size_t max_body) {
  const auto fill = [&]() -> Result<bool> {
    char chunk[65536];
    while (true) {
      const ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
      if (n < 0 && errno == EINTR) continue;
      if (n < 0) return fail(Errc::Io, std::strerror(errno));
      if (n == 0) return false;
      buffer.append(chunk, static_cast<std::size_t>(n));
      return true;
    }
  };
  std::size_t end;
  while ((end = buffer.find("\r\n\r\n")) == std::string::npos) {
    if (buffer.size() > 65536) return fail(Errc::InvalidArgument, "headers too long");
    auto more = fill();
    if (!more) return std::unexpected(more.error());
    if (!*more) {
      if (buffer.empty()) return std::optional<Request>();
      return fail(Errc::InvalidArgument, "the request ended early");
    }
  }
  Request r;
  std::string_view head(buffer.data(), end);
  const std::size_t line_end = head.find("\r\n");
  const std::string_view line = head.substr(0, line_end);
  const std::size_t sp1 = line.find(' '), sp2 = line.rfind(' ');
  if (sp1 == std::string_view::npos || sp2 == sp1) return fail(Errc::InvalidArgument, "a bad request line");
  r.method = std::string(line.substr(0, sp1));
  r.target = std::string(line.substr(sp1 + 1, sp2 - sp1 - 1));
  std::size_t at = line_end == std::string_view::npos ? head.size() : line_end + 2;
  while (at < head.size()) {
    std::size_t next = head.find("\r\n", at);
    if (next == std::string_view::npos) next = head.size();
    const std::string_view h = head.substr(at, next - at);
    const std::size_t colon = h.find(':');
    if (colon != std::string_view::npos) r.headers[lower(std::string(h.substr(0, colon)))] = trim(h.substr(colon + 1));
    at = next + 2;
  }
  buffer.erase(0, end + 4);
  if (lower(r.header("transfer-encoding")).find("chunked") != std::string::npos) {
    // Chunked: sizes in hex, each chunk after its line, a zero one at the end.
    while (true) {
      std::size_t eol;
      while ((eol = buffer.find("\r\n")) == std::string::npos) {
        auto more = fill();
        if (!more) return std::unexpected(more.error());
        if (!*more) return fail(Errc::InvalidArgument, "the body ended early");
      }
      const std::size_t size = std::strtoul(buffer.substr(0, eol).c_str(), nullptr, 16);
      buffer.erase(0, eol + 2);
      if (r.body.size() + size > max_body) return fail(Errc::Unsupported, "the body is too long");
      while (buffer.size() < size + 2) {
        auto more = fill();
        if (!more) return std::unexpected(more.error());
        if (!*more) return fail(Errc::InvalidArgument, "the body ended early");
      }
      r.body.append(buffer, 0, size);
      buffer.erase(0, size + 2);
      if (size == 0) break;
    }
    return std::optional(std::move(r));
  }
  const std::size_t length = r.has("content-length") ? std::strtoull(r.header("content-length").c_str(), nullptr, 10) : 0;
  if (length > max_body) return fail(Errc::Unsupported, "the body is too long");
  while (buffer.size() < length) {
    auto more = fill();
    if (!more) return std::unexpected(more.error());
    if (!*more) return fail(Errc::InvalidArgument, "the body ended early");
  }
  r.body = buffer.substr(0, length);
  buffer.erase(0, length);
  return std::optional(std::move(r));
}

/// localhost, 127.0.0.1 or [::1], with any port: where a page may come from, and what Host may name.
bool loopback_host(std::string host) {
  host = lower(host);
  if (host.starts_with("[")) {
    const std::size_t close = host.find(']');
    return close != std::string::npos && host.substr(0, close + 1) == "[::1]";
  }
  const std::size_t colon = host.find(':');
  if (colon != std::string::npos) host.resize(colon);
  return host == "localhost" || host == "127.0.0.1";
}

bool allowed_origin(const std::string& origin) {
  const std::size_t scheme = origin.find("://");
  if (scheme == std::string::npos) return false;
  const std::string s = lower(origin.substr(0, scheme));
  if (s != "http" && s != "https") return false;
  std::string rest = origin.substr(scheme + 3);
  if (const std::size_t slash = rest.find('/'); slash != std::string::npos) rest.resize(slash);
  return loopback_host(rest);
}

std::optional<std::string> base64_decode(std::string_view in) {
  static constexpr std::string_view kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  int bits = 0, value = 0;
  for (const char c : in) {
    if (c == '=') break;
    const std::size_t at = kAlphabet.find(c);
    if (at == std::string_view::npos) return std::nullopt;
    value = (value << 6) | static_cast<int>(at);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<char>((value >> bits) & 0xff));
    }
  }
  return out;
}

/// A mirrored header's value: as it is, or Base64 between =?base64? and ?=.
std::optional<std::string> header_value(const std::string& raw) {
  if (raw.starts_with("=?base64?") && raw.ends_with("?=") && raw.size() >= 11) return base64_decode(std::string_view(raw).substr(9, raw.size() - 11));
  return raw;
}

bool same_token(std::string_view a, std::string_view b) {
  unsigned diff = a.size() == b.size() ? 0 : 1;
  for (std::size_t i = 0; i < std::min(a.size(), b.size()); ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
  return diff == 0;
}

}  // namespace

std::string new_token() {
  std::random_device random;
  std::string out;
  for (int i = 0; i < 4; ++i) out += std::format("{:016x}", std::uniform_int_distribution<std::uint64_t>()(random));
  return out;
}

struct HttpServer::State {
  const Server* server = nullptr;
  HttpOptions options;
  int listener = -1;
  int wake[2] = {-1, -1};
  std::thread acceptor;
  std::mutex mutex;
  std::map<int, std::thread> connections;
  std::vector<std::thread> finished;
  struct Kept {
    Session session;
    Clock::time_point used;
  };
  std::map<std::string, Kept> sessions;  ///< legacy clients' by Mcp-Session-Id

  Response serve(const Request& r, int fd);
  void reap(bool all);
};

void HttpServer::State::reap(bool all) {
  std::vector<std::string> ended;
  {
    std::lock_guard lock(mutex);
    const auto now = Clock::now();
    for (auto it = sessions.begin(); it != sessions.end();) {
      if (all || now - it->second.used > std::chrono::hours(1)) {
        ended.push_back(it->first);
        it = sessions.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (const std::string& id : ended) server->backend().session_ended(id);
}

Response HttpServer::State::serve(const Request& r, int fd) {
  // DNS rebinding: a page elsewhere can't reach this, by its Origin or by the Host it names.
  if (r.has("origin") && !allowed_origin(r.header("origin"))) return json_response(403, error_response(nullptr, codes::kInvalidRequest, "this Origin isn't allowed"));
  if (!loopback_host(r.header("host"))) return json_response(403, error_response(nullptr, codes::kInvalidRequest, "this Host isn't allowed"));
  std::string target = r.target;
  if (const std::size_t q = target.find('?'); q != std::string::npos) target.resize(q);
  if (target != options.path) return {404, {}, {}, false};
  if (!options.token.empty()) {
    const std::string given = r.header("authorization");
    if (!given.starts_with("Bearer ") || !same_token(trim(std::string_view(given).substr(7)), options.token)) {
      Response refused = json_response(401, error_response(nullptr, codes::kInvalidRequest, "a bearer token is needed: Geryon's Settings show it, under AI > MCP"));
      refused.headers.emplace_back("WWW-Authenticate", "Bearer");
      return refused;
    }
  }
  if (r.method == "DELETE") {
    // A legacy client ending its session.
    const std::string id = r.header("mcp-session-id");
    bool known = false;
    {
      std::lock_guard lock(mutex);
      known = sessions.erase(id) > 0;
    }
    if (!known) return {404, {}, {}, false};
    server->backend().session_ended(id);
    return {200, {}, {}, false};
  }
  if (r.method != "POST") {
    Response refused{405, {}, {}, false};
    refused.headers.emplace_back("Allow", "POST, DELETE");
    return refused;
  }
  const json message = json::parse(r.body, nullptr, false);
  if (message.is_discarded()) return json_response(400, error_response(nullptr, codes::kParse, "not JSON"));
  if (!message.is_object()) return json_response(400, error_response(nullptr, codes::kInvalidRequest, "one JSON-RPC message a POST"));
  const std::string method = json_field(message, "method", "");
  const json params = message.contains("params") && message["params"].is_object() ? message["params"] : json::object();
  const json meta = params.contains("_meta") && params["_meta"].is_object() ? params["_meta"] : json::object();
  const json id = message.value("id", json());
  const auto mismatch = [&](const std::string& why) { return json_response(400, error_response(id, codes::kHeaderMismatch, "Header mismatch: " + why)); };

  Session session;
  std::string session_id;
  if (meta.contains(kMetaVersion)) {
    // Modern: the mirrored headers say what the body does.
    if (!r.has("mcp-protocol-version")) return mismatch("MCP-Protocol-Version is missing");
    if (!meta[kMetaVersion].is_string() || r.header("mcp-protocol-version") != meta[kMetaVersion].get<std::string>()) return mismatch("MCP-Protocol-Version isn't the body's");
    if (is_request(message)) {
      if (!r.has("mcp-method")) return mismatch("Mcp-Method is missing");
      if (r.header("mcp-method") != method) return mismatch("Mcp-Method '" + r.header("mcp-method") + "' isn't the body's '" + method + "'");
      if (method == "tools/call" || method == "prompts/get" || method == "resources/read") {
        const std::string named = json_field(params, method == "resources/read" ? "uri" : "name", "");
        if (!r.has("mcp-name")) return mismatch("Mcp-Name is missing");
        const auto given = header_value(r.header("mcp-name"));
        if (!given || *given != named) return mismatch("Mcp-Name isn't the body's");
      }
    }
  } else if (method == "initialize") {
    session.id = session_id = new_id("session");
  } else {
    // Legacy: its session, by the id its initialize was given.
    session_id = r.header("mcp-session-id");
    if (!session_id.empty()) {
      std::lock_guard lock(mutex);
      const auto it = sessions.find(session_id);
      if (it == sessions.end()) return json_response(404, error_response(id, codes::kInvalidRequest, "there's no session " + session_id + ": initialize again"));
      it->second.used = Clock::now();
      session = it->second.session;
    }
  }

  // The request on a thread of its own: a client that hangs up gives it up.
  std::atomic<bool> canceled = false, done = false;
  Reply reply;
  std::thread worker([&] {
    reply = server->handle(message, session, [&canceled] { return canceled.load(); });
    done = true;
  });
  while (!done.load()) {
    pollfd p{fd, POLLRDHUP, 0};
    if (::poll(&p, 1, 100) > 0 && (p.revents & (POLLRDHUP | POLLHUP | POLLERR))) canceled = true;
  }
  worker.join();
  if (method == "initialize" && session.legacy) {
    std::lock_guard lock(mutex);
    sessions[session_id] = {session, Clock::now()};
  }
  if (!reply.message) return {202, {}, {}, false};
  Response out = json_response(reply.status, *reply.message);
  if (method == "initialize" && session.legacy) out.headers.emplace_back("Mcp-Session-Id", session_id);
  return out;
}

Result<std::unique_ptr<HttpServer>> HttpServer::start(const Server& server, HttpOptions options) {
  auto state = std::make_shared<State>();
  state->server = &server;
  state->options = std::move(options);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(static_cast<std::uint16_t>(state->options.port));
  if (::inet_pton(AF_INET, state->options.host.c_str(), &address.sin_addr) != 1) return fail(Errc::InvalidArgument, "not an IPv4 address: " + state->options.host);
  state->listener = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (state->listener < 0) return fail(Errc::Io, std::string("socket: ") + std::strerror(errno));
  const int on = 1;
  ::setsockopt(state->listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
  if (::bind(state->listener, reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0 || ::listen(state->listener, 32) != 0) {
    const int e = errno;
    ::close(state->listener);
    return fail(Errc::Io, std::format("can't listen on {}:{}: {}", state->options.host, state->options.port, std::strerror(e)));
  }
  socklen_t length = sizeof address;
  ::getsockname(state->listener, reinterpret_cast<sockaddr*>(&address), &length);
  if (::pipe2(state->wake, O_CLOEXEC) != 0) {
    ::close(state->listener);
    return fail(Errc::Io, std::string("pipe: ") + std::strerror(errno));
  }
  std::unique_ptr<HttpServer> out(new HttpServer());
  out->port_ = ntohs(address.sin_port);
  out->state_ = state;
  state->acceptor = std::thread([state] {
    while (true) {
      pollfd fds[2] = {{state->listener, POLLIN, 0}, {state->wake[0], POLLIN, 0}};
      const int ready = ::poll(fds, 2, 5000);
      if (ready < 0 && errno == EINTR) continue;
      if (ready < 0 || fds[1].revents != 0) return;
      state->reap(false);
      if ((fds[0].revents & POLLIN) == 0) continue;
      const int client = ::accept4(state->listener, nullptr, nullptr, SOCK_CLOEXEC);
      if (client < 0) continue;
      std::lock_guard lock(state->mutex);
      for (std::thread& t : state->finished) t.join();
      state->finished.clear();
      state->connections.emplace(client, std::thread([state, client] {
        std::string buffer;
        while (true) {
          auto request = read_request(client, buffer, state->options.max_body);
          if (!request) {
            (void)write_response(client, json_response(request.error().code == Errc::Unsupported ? 413 : 400, error_response(nullptr, codes::kInvalidRequest, request.error().message)));
            break;
          }
          if (!*request) break;  // the client is done
          Response response = state->serve(**request, client);
          const bool closing = lower((*request)->header("connection")) == "close";
          response.close = closing;
          if (!write_response(client, response) || closing) break;
        }
        std::lock_guard inner(state->mutex);
        auto it = state->connections.find(client);
        if (it != state->connections.end()) {
          state->finished.push_back(std::move(it->second));
          state->connections.erase(it);
        }
        ::close(client);
      }));
    }
  });
  return out;
}

std::string HttpServer::url() const { return std::format("http://127.0.0.1:{}{}", port_, state_ != nullptr ? state_->options.path : "/mcp"); }

HttpServer::~HttpServer() {
  if (state_ == nullptr) return;
  const char byte = 0;
  (void)!::write(state_->wake[1], &byte, 1);
  state_->acceptor.join();
  {
    std::lock_guard lock(state_->mutex);
    for (auto& [fd, thread] : state_->connections) ::shutdown(fd, SHUT_RDWR);
  }
  while (true) {
    {
      std::lock_guard lock(state_->mutex);
      if (state_->connections.empty()) break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  for (std::thread& t : state_->finished) t.join();
  state_->reap(true);
  ::close(state_->listener);
  ::close(state_->wake[0]);
  ::close(state_->wake[1]);
}

}  // namespace geryon::mcp
