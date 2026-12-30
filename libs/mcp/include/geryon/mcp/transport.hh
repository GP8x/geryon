#pragma once

#include <atomic>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include "geryon/base/error.hh"
#include "geryon/mcp/server.hh"

namespace geryon::mcp {

/// Serves one byte stream as MCP's stdio binding frames it: a JSON-RPC message a line, either way.
/// Each request is handled on a thread of its own, so a long tool call doesn't hold up a ping or a
/// cancellation (`notifications/cancelled`). Returns when `in` ends and what it asked is answered;
/// with `stopping` set, the server is going, and what's under way is given up. The stream's session
/// (a legacy client's) ends with it.
void serve_stream(int in, int out, const Server& server, const std::atomic<bool>* stopping = nullptr);

/// Listens on a Unix socket, a stream served for each connection: how `geryon-cli mcp` reaches the
/// window that has its project open. The socket's directory is the user's alone.
class UnixServer {
 public:
  [[nodiscard]] static Result<std::unique_ptr<UnixServer>> start(const Server& server, const std::filesystem::path& path);
  ~UnixServer();
  UnixServer(const UnixServer&) = delete;
  UnixServer& operator=(const UnixServer&) = delete;
  [[nodiscard]] const std::filesystem::path& path() const { return path_; }
  /// Clients connected now.
  [[nodiscard]] int connections() const { return connections_.load(); }

 private:
  UnixServer() = default;
  struct State;
  std::shared_ptr<State> state_;
  std::filesystem::path path_;
  std::atomic<int> connections_{0};
};

/// Where the window that has a project open listens: `$XDG_RUNTIME_DIR/geryon/mcp-<hash>.sock`, by
/// the project's marker file.
[[nodiscard]] std::filesystem::path socket_path(const std::filesystem::path& project_marker);

/// Copies standard input to a Unix socket and the socket to standard output, until either ends:
/// `geryon-cli mcp` relaying to the window. Errc::NotFound where nothing listens there.
[[nodiscard]] Result<void> relay(const std::filesystem::path& socket, int in, int out);
/// Whether something listens on a Unix socket.
[[nodiscard]] bool listening(const std::filesystem::path& socket);

struct HttpOptions {
  std::string host = "127.0.0.1";  ///< the loopback only, as the specification asks of a local server
  int port = 0;                    ///< 0: one the system picks
  std::string token;               ///< the bearer token every request needs; empty for none (tests)
  std::string path = "/mcp";
  std::size_t max_body = 16u << 20;
};

/// MCP's Streamable HTTP binding on the loopback: each message a POST to one endpoint, a
/// JSON response; a bearer token; Origin and Host checked against DNS rebinding; modern requests'
/// mirrored headers checked against their bodies; legacy clients' sessions by Mcp-Session-Id.
class HttpServer {
 public:
  [[nodiscard]] static Result<std::unique_ptr<HttpServer>> start(const Server& server, HttpOptions options);
  ~HttpServer();
  HttpServer(const HttpServer&) = delete;
  HttpServer& operator=(const HttpServer&) = delete;
  [[nodiscard]] int port() const { return port_; }
  [[nodiscard]] std::string url() const;

 private:
  HttpServer() = default;
  struct State;
  std::shared_ptr<State> state_;
  int port_ = 0;
};

/// A random bearer token: 32 bytes as hex.
[[nodiscard]] std::string new_token();

}  // namespace geryon::mcp
