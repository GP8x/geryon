// MCP over byte streams: standard input and output, and the window's Unix socket.

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>

#include "geryon/base/hash.hh"
#include "geryon/base/json_field.hh"
#include "geryon/base/log.hh"
#include "geryon/mcp/transport.hh"

namespace geryon::mcp {

namespace {

using json = nlohmann::json;

/// Writes all of it: a socket without SIGPIPE, anything else as it is.
bool write_all(int fd, std::string_view data) {
  while (!data.empty()) {
    ssize_t n = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL);
    if (n < 0 && errno == ENOTSOCK) n = ::write(fd, data.data(), data.size());
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    data.remove_prefix(static_cast<std::size_t>(n));
  }
  return true;
}

constexpr std::size_t kMaxLine = 64u << 20;

}  // namespace

void serve_stream(int in, int out, const Server& server, const std::atomic<bool>* stopping) {
  std::mutex mutex;  // the output, the requests under way and the session
  Session session;
  session.id = new_id("session");
  std::map<std::string, std::shared_ptr<std::atomic<bool>>> under_way;
  // Each request's thread, joined once it's done: a long session doesn't keep them all.
  struct Worker {
    std::thread thread;
    std::shared_ptr<std::atomic<bool>> done;
  };
  std::vector<Worker> threads;
  const auto reap = [&threads] {
    std::erase_if(threads, [](Worker& w) {
      if (!w.done->load()) return false;
      w.thread.join();
      return true;
    });
  };
  const auto send = [&](const json& message) {
    const std::string line = message.dump(-1, ' ', false, json::error_handler_t::replace) + "\n";
    std::lock_guard lock(mutex);
    (void)write_all(out, line);
  };
  std::string buffer;
  char chunk[65536];
  bool overlong = false;
  while (true) {
    const ssize_t n = ::read(in, chunk, sizeof chunk);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    buffer.append(chunk, static_cast<std::size_t>(n));
    std::size_t start = 0;
    for (std::size_t end; (end = buffer.find('\n', start)) != std::string::npos; start = end + 1) {
      std::string_view line(buffer.data() + start, end - start);
      if (overlong) {
        overlong = false;  // the rest of a line too long to read
        continue;
      }
      while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.remove_suffix(1);
      if (line.empty()) continue;
      json message = json::parse(line, nullptr, false);
      if (message.is_discarded()) {
        send(error_response(nullptr, codes::kParse, "not JSON"));
        continue;
      }
      const std::string method = json_field(message, "method", "");
      if (method == "notifications/cancelled") {
        const std::string which = json_field<json>(json_object(message, "params"), "requestId", json()).dump();
        std::lock_guard lock(mutex);
        if (const auto it = under_way.find(which); it != under_way.end()) it->second->store(true);
        continue;
      }
      if (!is_request(message)) {
        Session copy;
        {
          std::lock_guard lock(mutex);
          copy = session;
        }
        if (Reply r = server.handle(message, copy); r.message) send(*r.message);
        continue;
      }
      // initialize sets the session up: before anything after it is read.
      if (method == "initialize") {
        Session copy;
        {
          std::lock_guard lock(mutex);
          copy = session;
        }
        Reply r = server.handle(message, copy);
        {
          std::lock_guard lock(mutex);
          session = copy;
        }
        if (r.message) send(*r.message);
        continue;
      }
      auto canceled = std::make_shared<std::atomic<bool>>(false);
      const std::string key = message["id"].dump();
      Session copy;
      {
        std::lock_guard lock(mutex);
        under_way[key] = canceled;
        copy = session;
      }
      auto done = std::make_shared<std::atomic<bool>>(false);
      threads.push_back({std::thread([&, message = std::move(message), key, canceled, copy, done]() mutable {
                           Reply r = server.handle(message, copy, [canceled] { return canceled->load(); });
                           // A canceled request is answered no more.
                           if (r.message && !canceled->load()) send(*r.message);
                           {
                             std::lock_guard lock(mutex);
                             under_way.erase(key);
                           }
                           done->store(true);
                         }),
                         done});
    }
    reap();
    buffer.erase(0, start);
    if (buffer.size() > kMaxLine) {
      send(error_response(nullptr, codes::kInvalidRequest, "a message longer than 64 MiB"));
      buffer.clear();
      overlong = true;
    }
  }
  // The client is done: what it asked is answered, unless the server is going.
  if (stopping != nullptr && stopping->load()) {
    std::lock_guard lock(mutex);
    for (auto& [key, flag] : under_way) flag->store(true);
  }
  for (Worker& w : threads) w.thread.join();
  server.backend().session_ended(session.id);
}

// --- The window's socket ---------------------------------------------------------------------

std::filesystem::path socket_path(const std::filesystem::path& project_marker) {
  std::filesystem::path base;
  if (const char* runtime = std::getenv("XDG_RUNTIME_DIR"); runtime != nullptr && *runtime == '/') base = std::filesystem::path(runtime) / "geryon";
  if (base.empty()) base = std::filesystem::path("/tmp") / ("geryon-" + std::to_string(::getuid()));
  std::error_code ec;
  std::filesystem::path canonical = std::filesystem::weakly_canonical(project_marker, ec);
  if (ec) canonical = project_marker;
  return base / ("mcp-" + sha256_hex(canonical.string()).substr(0, 16) + ".sock");
}

namespace {

Result<int> connect_unix(const std::filesystem::path& path) {
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  const std::string text = path.string();
  if (text.size() >= sizeof address.sun_path) return fail(Errc::InvalidArgument, "the socket's path is too long: " + text);
  std::memcpy(address.sun_path, text.c_str(), text.size() + 1);
  const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return fail(Errc::Io, std::string("socket: ") + std::strerror(errno));
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0) {
    const int e = errno;
    ::close(fd);
    if (e == ENOENT || e == ECONNREFUSED) return fail(Errc::NotFound, "nothing listens on " + text);
    return fail(Errc::Io, "can't connect to " + text + ": " + std::strerror(e));
  }
  return fd;
}

}  // namespace

bool listening(const std::filesystem::path& socket) {
  auto fd = connect_unix(socket);
  if (!fd) return false;
  ::close(*fd);
  return true;
}

Result<void> relay(const std::filesystem::path& socket, int in, int out) {
  auto connected = connect_unix(socket);
  if (!connected) return std::unexpected(connected.error());
  const int fd = *connected;
  bool reading_in = true;
  char chunk[65536];
  while (true) {
    pollfd fds[2] = {{fd, POLLIN, 0}, {reading_in ? in : -1, POLLIN, 0}};
    if (::poll(fds, 2, -1) < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
      const ssize_t n = ::read(fd, chunk, sizeof chunk);
      if (n <= 0) break;  // the window went, or closed its side
      if (!write_all(out, std::string_view(chunk, static_cast<std::size_t>(n)))) break;
    }
    if (reading_in && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      const ssize_t n = ::read(in, chunk, sizeof chunk);
      if (n <= 0) {
        // The client is done: the window answers what's under way, then closes its side.
        reading_in = false;
        ::shutdown(fd, SHUT_WR);
      } else if (!write_all(fd, std::string_view(chunk, static_cast<std::size_t>(n)))) {
        break;
      }
    }
  }
  ::close(fd);
  return {};
}

struct UnixServer::State {
  const Server* server = nullptr;
  int listener = -1;
  int wake[2] = {-1, -1};
  std::thread acceptor;
  std::mutex mutex;
  std::map<int, std::thread> clients;  ///< by their sockets
  std::vector<std::thread> finished;
  std::atomic<int>* count = nullptr;
  std::atomic<bool> stopping{false};
};

Result<std::unique_ptr<UnixServer>> UnixServer::start(const Server& server, const std::filesystem::path& path) {
  std::error_code ec;
  std::filesystem::create_directories(path.parent_path(), ec);
  ::chmod(path.parent_path().c_str(), 0700);
  if (std::filesystem::exists(path, ec)) {
    if (listening(path)) return fail(Errc::Locked, "another Geryon serves MCP for this project already (" + path.string() + ")");
    std::filesystem::remove(path, ec);  // left by one that ended without taking it away
  }
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  const std::string text = path.string();
  if (text.size() >= sizeof address.sun_path) return fail(Errc::InvalidArgument, "the socket's path is too long: " + text);
  std::memcpy(address.sun_path, text.c_str(), text.size() + 1);
  auto state = std::make_shared<State>();
  state->server = &server;
  state->listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (state->listener < 0) return fail(Errc::Io, std::string("socket: ") + std::strerror(errno));
  const mode_t was = ::umask(0077);
  const int bound = ::bind(state->listener, reinterpret_cast<const sockaddr*>(&address), sizeof address);
  ::umask(was);
  if (bound != 0 || ::listen(state->listener, 16) != 0) {
    const int e = errno;
    ::close(state->listener);
    return fail(Errc::Io, "can't listen on " + text + ": " + std::strerror(e));
  }
  if (::pipe2(state->wake, O_CLOEXEC) != 0) {
    ::close(state->listener);
    return fail(Errc::Io, std::string("pipe: ") + std::strerror(errno));
  }
  std::unique_ptr<UnixServer> out(new UnixServer());
  out->path_ = path;
  state->count = &out->connections_;
  out->state_ = state;
  state->acceptor = std::thread([state] {
    while (true) {
      pollfd fds[2] = {{state->listener, POLLIN, 0}, {state->wake[0], POLLIN, 0}};
      if (::poll(fds, 2, -1) < 0) {
        if (errno == EINTR) continue;
        return;
      }
      if (fds[1].revents != 0) return;
      if ((fds[0].revents & POLLIN) == 0) continue;
      const int client = ::accept4(state->listener, nullptr, nullptr, SOCK_CLOEXEC);
      if (client < 0) continue;
      std::lock_guard lock(state->mutex);
      // Those that ended are joined as others come.
      for (std::thread& t : state->finished) t.join();
      state->finished.clear();
      ++*state->count;
      state->clients.emplace(client, std::thread([state, client] {
        serve_stream(client, client, *state->server, &state->stopping);
        std::lock_guard inner(state->mutex);
        --*state->count;
        auto it = state->clients.find(client);
        if (it != state->clients.end()) {
          state->finished.push_back(std::move(it->second));
          state->clients.erase(it);
        }
        ::close(client);
      }));
    }
  });
  return out;
}

UnixServer::~UnixServer() {
  if (state_ == nullptr) return;
  state_->stopping = true;
  const char byte = 0;
  (void)!::write(state_->wake[1], &byte, 1);
  state_->acceptor.join();
  {
    std::lock_guard lock(state_->mutex);
    for (auto& [fd, thread] : state_->clients) ::shutdown(fd, SHUT_RDWR);  // their streams end
  }
  // Each takes itself out of the map as it ends.
  while (true) {
    {
      std::lock_guard lock(state_->mutex);
      if (state_->clients.empty()) break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  for (std::thread& t : state_->finished) t.join();
  ::close(state_->listener);
  ::close(state_->wake[0]);
  ::close(state_->wake[1]);
  std::error_code ec;
  std::filesystem::remove(path_, ec);
}

}  // namespace geryon::mcp
