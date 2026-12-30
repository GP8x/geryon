// libFuzzer harness for what the MCP server and the AI read from outside: an MCP client's messages,
// as the server takes them; HTTP requests, as the loopback server reads them off a socket;
// mcp.toml; and the sidecar's JSON (chat transcripts, batches, review items), which other processes
// write; and what's kept of an endpoint's capabilities, which a profile's overrides in ai.toml
// reach too.
//
// The first byte picks which; the rest is the input.

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "geryon/ai/actions.hh"
#include "geryon/ai/batch.hh"
#include "geryon/ai/probe.hh"
#include "geryon/ai/transcript.hh"
#include "geryon/mcp/client.hh"
#include "geryon/mcp/server.hh"
#include "geryon/mcp/transport.hh"

using namespace geryon;
using nlohmann::json;

namespace {

/// A backend that answers everything, as Geryon's does, without a program.
class Stub final : public mcp::Backend {
 public:
  json tools() override { return json::array({{{"name", "echo"}, {"description", "says it back"}, {"inputSchema", {{"type", "object"}}}}}); }
  Result<json> call_tool(const mcp::CallContext&, const std::string& name, const json& arguments) override {
    if (name != "echo") return fail(Errc::NotFound, "no tool " + name);
    return mcp::tool_result(arguments);
  }
  Result<json> read_resource(const mcp::CallContext&, const std::string& uri) override {
    return json::array({{{"uri", uri}, {"text", "x"}}});
  }
};

const mcp::Server& server() {
  static const mcp::Server s(std::make_shared<Stub>(), {"geryon", "fuzz"});
  return s;
}

int http_port() {
  static std::unique_ptr<mcp::HttpServer> http = [] {
    auto started = mcp::HttpServer::start(server(), {.port = 0, .token = "t", .max_body = 1 << 20});
    return started ? std::move(*started) : nullptr;
  }();
  return http != nullptr ? http->port() : 0;
}

void over_http(std::string_view request) {
  const int port = http_port();
  if (port == 0) return;
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(static_cast<std::uint16_t>(port));
  ::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) != 0) {
    ::close(fd);
    return;
  }
  (void)::send(fd, request.data(), request.size(), MSG_NOSIGNAL);
  ::shutdown(fd, SHUT_WR);
  char chunk[4096];
  pollfd p{fd, POLLIN, 0};
  while (::poll(&p, 1, 2000) > 0 && ::read(fd, chunk, sizeof chunk) > 0) {
  }
  ::close(fd);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) return 0;
  const std::string_view input(reinterpret_cast<const char*>(data + 1), size - 1);
  switch (data[0] % 4) {
    case 0: {
      // A message, in a legacy session and as a modern request: what it does, never what it crashes.
      const json message = json::parse(input, nullptr, false);
      mcp::Session session;
      session.id = "s";
      (void)server().handle(message, session);
      session.legacy = true;
      (void)server().handle(message, session);
      break;
    }
    case 1:
      (void)mcp::parse_servers(input, "mcp.toml");
      break;
    case 2:
      over_http(input);
      break;
    case 3: {
      const json j = json::parse(input, nullptr, false);
      (void)ai::ChatTranscript::from_json(j);
      if (auto b = ai::BatchState::from_json(j)) (void)b->to_json();
      (void)ai::proposal_from_json(j);
      (void)ai::Capabilities::from_json(j).to_json();
      break;
    }
  }
  return 0;
}
