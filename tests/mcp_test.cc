// MCP: the dual-era server, its transports, the client of external servers (against a legacy mock
// and Geryon's own), mcp.toml, and the drafts of the AI tools.

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <optional>
#include <thread>

#include "geryon/ai/actions.hh"
#include "geryon/ai/external_tools.hh"
#include "geryon/ai/mcp_tools.hh"
#include "geryon/base/file.hh"
#include "geryon/mcp/client.hh"
#include "geryon/mcp/server.hh"
#include "geryon/mcp/transport.hh"
#include "test_support.hh"

extern char** environ;

using namespace geryon;
using nlohmann::json;
using namespace std::chrono_literals;

namespace {

json modern_meta() {
  return {{mcp::kMetaVersion, std::string(mcp::kModern)}, {mcp::kMetaClientInfo, {{"name", "test"}, {"version", "1"}}}, {mcp::kMetaClientCapabilities, json::object()}};
}

json request(int id, const std::string& method, json params = json::object(), bool modern = true) {
  if (modern) params["_meta"] = modern_meta();
  return {{"jsonrpc", "2.0"}, {"id", id}, {"method", method}, {"params", std::move(params)}};
}

/// A backend of two tools: echo, and wait (until canceled, or a second).
class Echo final : public mcp::Backend {
 public:
  json tools() override {
    json echo = {{"name", "echo"}, {"description", "says it back"}};
    echo["inputSchema"] = {{"type", "object"}};
    echo["inputSchema"]["properties"]["text"] = {{"type", "string"}, {"x-mcp-header", "Text"}};
    json wait = {{"name", "wait"}, {"description", "waits"}};
    wait["inputSchema"] = {{"type", "object"}};
    json broken = {{"name", "broken"}, {"description", "a bad annotation"}};
    broken["inputSchema"] = {{"type", "object"}};
    broken["inputSchema"]["properties"]["n"] = {{"type", "number"}, {"x-mcp-header", "N"}};
    return json::array({echo, wait, broken});
  }
  Result<json> call_tool(const mcp::CallContext& context, const std::string& name, const json& arguments) override {
    {
      std::lock_guard lock(mutex);
      clients.push_back(context.client);
      sessions.push_back(context.session);
    }
    if (name == "echo") return mcp::tool_result(json{{"said", arguments.value("text", std::string())}});
    if (name == "wait") {
      for (int i = 0; i < 100 && !context.canceled(); ++i) std::this_thread::sleep_for(10ms);
      canceled = context.canceled();
      return mcp::tool_result(json("waited"));
    }
    return fail(Errc::NotFound, "no tool " + name);
  }
  std::string instructions() override { return "Echoes."; }
  void session_ended(const std::string& session) override {
    std::lock_guard lock(mutex);
    ended.push_back(session);
  }
  std::mutex mutex;
  std::vector<std::string> clients, sessions, ended;
  std::atomic<bool> canceled = false;
};

/// A line-at-a-time peer of a stream: what the client side of a socketpair says and hears.
struct Peer {
  int fd;
  std::string buffer;
  void say(const json& m) const {
    const std::string line = m.dump() + "\n";
    REQUIRE(::write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size()));
  }
  json hear() {
    while (buffer.find('\n') == std::string::npos) {
      char chunk[4096];
      const ssize_t n = ::read(fd, chunk, sizeof chunk);
      if (n <= 0) return nullptr;
      buffer.append(chunk, static_cast<std::size_t>(n));
    }
    const std::size_t end = buffer.find('\n');
    json m = json::parse(buffer.substr(0, end));
    buffer.erase(0, end + 1);
    return m;
  }
};

/// A raw HTTP exchange with the loopback: status, headers (lower-cased) and body.
struct Http {
  int status = 0;
  std::map<std::string, std::string> headers;
  std::string body;
};

Http http(int port, const std::string& method, const std::string& body, const std::vector<std::string>& headers, const std::string& host = "127.0.0.1") {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in address{};
  address.sin_family = AF_INET;
  address.sin_port = htons(static_cast<std::uint16_t>(port));
  ::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
  REQUIRE(::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof address) == 0);
  std::string out = method + " /mcp HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
  for (const std::string& h : headers) out += h + "\r\n";
  out += "\r\n" + body;
  REQUIRE(::send(fd, out.data(), out.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(out.size()));
  std::string in;
  char chunk[4096];
  for (ssize_t n; (n = ::read(fd, chunk, sizeof chunk)) > 0;) in.append(chunk, static_cast<std::size_t>(n));
  ::close(fd);
  Http r;
  const std::size_t head_end = in.find("\r\n\r\n");
  REQUIRE(head_end != std::string::npos);
  r.status = std::stoi(in.substr(9, 3));
  std::size_t at = in.find("\r\n") + 2;
  while (at < head_end) {
    const std::size_t next = in.find("\r\n", at);
    const std::string line = in.substr(at, next - at);
    const std::size_t colon = line.find(':');
    std::string name = line.substr(0, colon);
    for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    r.headers[name] = line.substr(colon + 2);
    at = next + 2;
  }
  r.body = in.substr(head_end + 4);
  return r;
}

std::vector<std::string> modern_headers(const std::string& method, const std::string& name = {}, const std::string& token = "t0k") {
  std::vector<std::string> h = {"Content-Type: application/json", "Accept: application/json, text/event-stream", "MCP-Protocol-Version: " + std::string(mcp::kModern),
                                "Mcp-Method: " + method, "Authorization: Bearer " + token};
  if (!name.empty()) h.push_back("Mcp-Name: " + name);
  return h;
}

/// tests/mcp_mock_server.py over HTTP: its port, stopped with the test.
class LegacyHttpMock {
 public:
  LegacyHttpMock() {
    int fds[2];
    REQUIRE(::pipe(fds) == 0);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, fds[0]);
    const std::string script = std::string(GERYON_TESTS_DIR) + "/mcp_mock_server.py";
    std::vector<char*> argv = {const_cast<char*>("python3"), const_cast<char*>("-I"), const_cast<char*>(script.c_str()), const_cast<char*>("--http"), nullptr};
    REQUIRE(posix_spawnp(&pid_, "python3", &actions, nullptr, argv.data(), environ) == 0);
    posix_spawn_file_actions_destroy(&actions);
    ::close(fds[1]);
    out_ = ::fdopen(fds[0], "r");
    char line[64] = {};
    REQUIRE(std::fgets(line, sizeof line, out_) != nullptr);
    port_ = std::stoi(std::string(line).substr(5));
  }
  ~LegacyHttpMock() {
    ::kill(pid_, SIGTERM);
    ::waitpid(pid_, nullptr, 0);
    std::fclose(out_);
  }
  [[nodiscard]] int port() const { return port_; }

 private:
  pid_t pid_ = 0;
  FILE* out_ = nullptr;
  int port_ = 0;
};

}  // namespace

TEST_CASE("the server answers both eras: modern requests by their _meta, legacy ones after initialize") {
  auto echo = std::make_shared<Echo>();
  const mcp::Server server(echo, {"geryon", "1.0"});
  mcp::Session session;
  session.id = "s1";

  // Modern: stateless, the version and capabilities in each request.
  mcp::Reply r = server.handle(request(1, "tools/list"), session);
  REQUIRE(r.message);
  CHECK(r.status == 200);
  CHECK((*r.message)["result"]["resultType"] == "complete");
  CHECK((*r.message)["result"]["_meta"][mcp::kMetaServerInfo]["name"] == "geryon");
  CHECK((*r.message)["result"]["tools"].size() == 3);
  r = server.handle(request(2, "server/discover"), session);
  CHECK((*r.message)["result"]["supportedVersions"][0] == mcp::kModern);
  CHECK((*r.message)["result"]["instructions"] == "Echoes.");
  r = server.handle(request(3, "tools/call", {{"name", "echo"}, {"arguments", {{"text", "hi"}}}}), session);
  CHECK((*r.message)["result"]["structuredContent"]["said"] == "hi");
  CHECK(echo->clients.back() == "test");
  CHECK(echo->sessions.back().empty());  // no session in a modern request
  // A version it doesn't speak: the ones it does.
  json old = request(4, "tools/list");
  old["params"]["_meta"][mcp::kMetaVersion] = "2099-01-01";
  r = server.handle(old, session);
  CHECK(r.status == 400);
  CHECK((*r.message)["error"]["code"] == mcp::codes::kUnsupportedVersion);
  CHECK((*r.message)["error"]["data"]["supported"][1] == "2025-11-25");
  // No capabilities, no _meta at all, no such method, no such tool.
  json bare = request(5, "tools/list");
  bare["params"]["_meta"].erase(mcp::kMetaClientCapabilities);
  CHECK(server.handle(bare, session).status == 400);
  r = server.handle(request(6, "tools/list", json::object(), false), session);
  CHECK((*r.message)["error"]["code"] == mcp::codes::kInvalidParams);
  r = server.handle(request(7, "frobnicate"), session);
  CHECK(r.status == 404);
  CHECK((*r.message)["error"]["code"] == mcp::codes::kMethodNotFound);
  r = server.handle(request(8, "tools/call", {{"name", "nothing"}}), session);
  CHECK((*r.message)["error"]["code"] == mcp::codes::kInvalidParams);
  CHECK(server.handle(request(9, "ping", json::object(), false), session).message->contains("result"));  // ping goes either way

  // Legacy: initialize, then requests without _meta in its session.
  r = server.handle(request(10, "initialize", {{"protocolVersion", "2025-06-18"}, {"clientInfo", {{"name", "old"}}}, {"capabilities", json::object()}}, false), session);
  CHECK((*r.message)["result"]["protocolVersion"] == "2025-06-18");
  CHECK((*r.message)["result"]["serverInfo"]["name"] == "geryon");
  CHECK_FALSE((*r.message)["result"].contains("resultType"));
  CHECK(session.legacy);
  r = server.handle(request(11, "tools/call", {{"name", "echo"}, {"arguments", {{"text", "yo"}}}}, false), session);
  CHECK((*r.message)["result"]["content"][0]["text"] == R"({"said":"yo"})");
  CHECK(echo->sessions.back() == "s1");
  CHECK(echo->clients.back() == "old");
  // A version it doesn't know: its newest legacy one.
  mcp::Session other;
  r = server.handle(request(12, "initialize", {{"protocolVersion", "2023-01-01"}}, false), other);
  CHECK((*r.message)["result"]["protocolVersion"] == "2025-11-25");
  // Notifications have no answer.
  CHECK_FALSE(server.handle({{"jsonrpc", "2.0"}, {"method", "notifications/initialized"}}, session).message);
}

TEST_CASE("a stream: requests on threads of their own, cancellation, the session's end") {
  auto echo = std::make_shared<Echo>();
  const mcp::Server server(echo, {"geryon", "1.0"});
  int pair[2];
  REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  std::thread serving([&] { mcp::serve_stream(pair[1], pair[1], server); });
  Peer client{pair[0], {}};
  client.say(request(1, "initialize", {{"protocolVersion", "2025-11-25"}, {"clientInfo", {{"name", "legacy"}}}}, false));
  CHECK(client.hear()["result"]["protocolVersion"] == "2025-11-25");
  client.say({{"jsonrpc", "2.0"}, {"method", "notifications/initialized"}});
  // A long call, and a ping meanwhile: the ping's answer comes first; then the call is canceled.
  client.say(request(2, "tools/call", {{"name", "wait"}}, false));
  client.say(request(3, "ping", json::object(), false));
  CHECK(client.hear()["id"] == 3);
  client.say({{"jsonrpc", "2.0"}, {"method", "notifications/cancelled"}, {"params", {{"requestId", 2}}}});
  // Not JSON: an error with no id; then one that does come back.
  const std::string junk = "{nope\n";
  REQUIRE(::write(pair[0], junk.data(), junk.size()) == static_cast<ssize_t>(junk.size()));
  CHECK(client.hear()["error"]["code"] == mcp::codes::kParse);
  // Fields of the wrong kind: a method that's a number is refused, a cancellation of nothing ignored.
  client.say({{"jsonrpc", "2.0"}, {"id", 9}, {"method", 5}});
  json refused = client.hear();
  CHECK(refused["id"] == 9);
  CHECK(refused["error"]["code"] == mcp::codes::kInvalidRequest);
  client.say({{"jsonrpc", "2.0"}, {"method", "notifications/cancelled"}, {"params", "all"}});
  client.say(request(4, "tools/call", {{"name", "echo"}, {"arguments", {{"text", "after"}}}}, false));
  json heard = client.hear();
  CHECK(heard["id"] == 4);  // the canceled call isn't answered
  for (int i = 0; i < 200 && !echo->canceled; ++i) std::this_thread::sleep_for(10ms);
  CHECK(echo->canceled);
  // A long session: each request's thread goes once it's done, not when the session ends (each
  // kept would hold its stack, 8 MiB of address space).
  const auto vm_kib = [] {
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
      if (line.starts_with("VmSize:")) return std::stol(line.substr(7));
    }
    return 0L;
  };
  const long before = vm_kib();
  for (int i = 0; i < 64; ++i) {
    client.say(request(100 + i, "ping", json::object(), false));
    CHECK(client.hear()["id"] == 100 + i);
  }
  CHECK_MESSAGE(vm_kib() - before < 128 * 1024, "VmSize grew by " << (vm_kib() - before) << " KiB");
  ::shutdown(pair[0], SHUT_WR);
  serving.join();
  REQUIRE(echo->ended.size() == 1);
  CHECK(echo->ended[0] == echo->sessions.back());
  ::close(pair[0]);
  ::close(pair[1]);
}

TEST_CASE("the window's Unix socket, and the relay to it") {
  test::TempDir d;
  auto echo = std::make_shared<Echo>();
  const mcp::Server server(echo, {"geryon", "1.0"});
  const std::filesystem::path path = d.path() / "run" / "mcp.sock";
  CHECK_FALSE(mcp::listening(path));
  auto listener = mcp::UnixServer::start(server, path);
  REQUIRE(listener);
  CHECK(mcp::listening(path));
  CHECK((std::filesystem::status(path.parent_path()).permissions() & std::filesystem::perms::group_all) == std::filesystem::perms::none);
  CHECK_FALSE(mcp::UnixServer::start(server, path));  // one window a project
  // The relay: a pipe in, a pipe out, as geryon-cli mcp's standard streams.
  int in[2], out[2];
  REQUIRE(::pipe(in) == 0);
  REQUIRE(::pipe(out) == 0);
  std::thread relaying([&] { CHECK(mcp::relay(path, in[0], out[1])); ::close(out[1]); });
  const std::string line = request(1, "tools/call", {{"name", "echo"}, {"arguments", {{"text", "relayed"}}}}).dump() + "\n";
  REQUIRE(::write(in[1], line.data(), line.size()) == static_cast<ssize_t>(line.size()));
  ::close(in[1]);
  Peer reader{out[0], {}};
  CHECK(reader.hear()["result"]["structuredContent"]["said"] == "relayed");
  relaying.join();
  ::close(in[0]);
  ::close(out[0]);
  for (int i = 0; i < 200 && (*listener)->connections() > 0; ++i) std::this_thread::sleep_for(10ms);
  CHECK((*listener)->connections() == 0);
  listener->reset();
  CHECK_FALSE(std::filesystem::exists(path));
  CHECK(mcp::relay(path, 0, 1).error().code == Errc::NotFound);
  // Where a project's socket is: by its marker, the same each time.
  CHECK(mcp::socket_path("/p/a.gpr") == mcp::socket_path("/p/a.gpr"));
  CHECK(mcp::socket_path("/p/a.gpr") != mcp::socket_path("/p/b.gpr"));
}

TEST_CASE("HTTP: the token, Origin and Host, mirrored headers, legacy sessions") {
  auto echo = std::make_shared<Echo>();
  const mcp::Server server(echo, {"geryon", "1.0"});
  auto started = mcp::HttpServer::start(server, {.port = 0, .token = "t0k"});
  REQUIRE(started);
  const int port = (*started)->port();
  CHECK((*started)->url() == "http://127.0.0.1:" + std::to_string(port) + "/mcp");
  const std::string call = request(1, "tools/call", {{"name", "echo"}, {"arguments", {{"text", "hi"}}}}).dump();

  Http r = http(port, "POST", call, modern_headers("tools/call", "echo"));
  CHECK(r.status == 200);
  CHECK(json::parse(r.body)["result"]["structuredContent"]["said"] == "hi");
  CHECK(http(port, "POST", call, modern_headers("tools/call", "echo", "wrong")).status == 401);
  auto evil = modern_headers("tools/call", "echo");
  evil.push_back("Origin: https://evil.example");
  CHECK(http(port, "POST", call, evil).status == 403);
  auto local = modern_headers("tools/call", "echo");
  local.push_back("Origin: http://localhost:3000");
  CHECK(http(port, "POST", call, local).status == 200);
  CHECK(http(port, "POST", call, modern_headers("tools/call", "echo"), "attacker.example:" + std::to_string(port)).status == 403);
  // The mirrored headers say what the body does.
  r = http(port, "POST", call, modern_headers("tools/call", "other"));
  CHECK(r.status == 400);
  CHECK(json::parse(r.body)["error"]["code"] == mcp::codes::kHeaderMismatch);
  CHECK(http(port, "POST", call, modern_headers("tools/list", "echo")).status == 400);
  CHECK(http(port, "POST", call, modern_headers("tools/call", "=?base64?ZWNobw==?=")).status == 200);  // "echo", encoded
  r = http(port, "POST", request(2, "frobnicate").dump(), modern_headers("frobnicate"));
  CHECK(r.status == 404);
  CHECK(json::parse(r.body)["error"]["code"] == mcp::codes::kMethodNotFound);
  CHECK(http(port, "GET", "", {"Authorization: Bearer t0k"}).status == 405);
  // Fields of the wrong kind are refused, not thrown: a method that's a number, a tool's name too.
  r = http(port, "POST", json{{"jsonrpc", "2.0"}, {"id", 7}, {"method", 5}}.dump(), {"Content-Type: application/json", "Authorization: Bearer t0k"});
  CHECK(r.status == 400);
  CHECK(json::parse(r.body)["error"]["code"] == mcp::codes::kInvalidRequest);
  r = http(port, "POST", request(8, "tools/call", {{"name", 5}}).dump(), modern_headers("tools/call", "5"));
  CHECK(r.status == 400);
  CHECK(json::parse(r.body)["error"]["code"] == mcp::codes::kHeaderMismatch);

  // Legacy: initialize gives a session id, which later requests carry; DELETE ends it.
  const std::vector<std::string> legacy = {"Content-Type: application/json", "Authorization: Bearer t0k"};
  r = http(port, "POST", request(3, "initialize", {{"protocolVersion", "2025-03-26"}}, false).dump(), legacy);
  CHECK(r.status == 200);
  const std::string id = r.headers["mcp-session-id"];
  REQUIRE_FALSE(id.empty());
  std::vector<std::string> in_session = legacy;
  in_session.push_back("Mcp-Session-Id: " + id);
  in_session.push_back("MCP-Protocol-Version: 2025-03-26");
  CHECK(http(port, "POST", json{{"jsonrpc", "2.0"}, {"method", "notifications/initialized"}}.dump(), in_session).status == 202);
  r = http(port, "POST", request(4, "tools/call", {{"name", "echo"}, {"arguments", {{"text", "old"}}}}, false).dump(), in_session);
  CHECK(r.status == 200);
  CHECK(echo->sessions.back() == id);
  std::vector<std::string> lost = legacy;
  lost.push_back("Mcp-Session-Id: nonesuch");
  CHECK(http(port, "POST", request(5, "tools/list", json::object(), false).dump(), lost).status == 404);
  CHECK(http(port, "DELETE", "", in_session).status == 200);
  CHECK(echo->ended == std::vector<std::string>{id});
  CHECK(http(port, "DELETE", "", in_session).status == 404);
}

TEST_CASE("the client: a modern server statelessly, mirrored headers, bad annotations left out") {
  auto echo = std::make_shared<Echo>();
  const mcp::Server server(echo, {"geryon", "1.0"});
  auto started = mcp::HttpServer::start(server, {.port = 0, .token = "s3cret"});
  REQUIRE(started);
  mcp::ServerConfig config;
  config.name = "own";
  config.url = (*started)->url();
  config.bearer = "env:GERYON_TEST_TOKEN";
  const auto secret = [](std::string_view ref) -> Result<std::string> {
    if (ref == "env:GERYON_TEST_TOKEN") return std::string("s3cret");
    return fail(Errc::NotFound, "no " + std::string(ref));
  };
  auto client = mcp::Client::connect(config, secret, {});
  REQUIRE(client);
  CHECK((*client)->modern());
  CHECK((*client)->version() == mcp::kModern);
  CHECK((*client)->server().version == "1.0");
  auto tools = (*client)->list_tools();
  REQUIRE(tools);
  CHECK(tools->size() == 2);  // "broken" mirrors a number: left out
  auto called = (*client)->call_tool("echo", {{"text", "héllo wörld"}});  // a header in Base64
  REQUIRE(called);
  CHECK(mcp::result_text(*called) == R"({"said":"héllo wörld"})");
  CHECK(echo->clients.back() == "geryon");
  // A wrong token: refused, and said.
  config.bearer = "env:NOPE";
  CHECK_FALSE(mcp::Client::connect(config, secret, {}));
}

TEST_CASE("the client: legacy servers over stdio and HTTP, initialize after server/discover fails") {
  // stdio: the mock, which wants initialize first.
  mcp::ServerConfig config;
  config.name = "mock";
  config.command = {"python3", "-I", std::string(GERYON_TESTS_DIR) + "/mcp_mock_server.py"};
  config.timeout = 20;
  auto client = mcp::Client::connect(config, {}, {.self = {"geryon", "1"}, .probe = 3000ms});
  REQUIRE(client);
  CHECK_FALSE((*client)->modern());
  CHECK((*client)->version() == "2025-06-18");
  auto tools = (*client)->list_tools();
  REQUIRE(tools);
  REQUIRE(tools->size() == 3);
  CHECK((*tools)[0]["annotations"]["readOnlyHint"] == true);
  auto echoed = (*client)->call_tool("echo", {{"text", "legacy"}});
  REQUIRE(echoed);
  CHECK(mcp::result_text(*echoed) == "legacy");
  // A call given up: canceled, and the server told.
  std::atomic<bool> stop = false;
  std::thread stopper([&] {
    std::this_thread::sleep_for(300ms);
    stop = true;
  });
  auto slow = (*client)->call_tool("slow", {{"seconds", 5}}, [&] { return stop.load(); });
  stopper.join();
  REQUIRE_FALSE(slow);
  CHECK(slow.error().code == Errc::Canceled);
  auto state = (*client)->call_tool("_state", json::object());
  REQUIRE(state);
  const json seen = json::parse(mcp::result_text(*state));
  CHECK(seen["initialized"] == true);
  CHECK(seen["refused"] == json::array({-32601}));  // its roots/list, refused
  CHECK(seen["cancelled"].size() == 1);
  client->reset();  // its standard input closed: it ends

  // HTTP: a session id, and a tools/call answered as an event stream.
  LegacyHttpMock mock;
  mcp::ServerConfig over_http;
  over_http.name = "mockhttp";
  over_http.url = "http://127.0.0.1:" + std::to_string(mock.port()) + "/mcp";
  auto http_client = mcp::Client::connect(over_http, {}, {});
  REQUIRE(http_client);
  CHECK_FALSE((*http_client)->modern());
  REQUIRE((*http_client)->list_tools());
  auto poked = (*http_client)->call_tool("poke", json::object());
  REQUIRE(poked);
  CHECK(mcp::result_text(*poked) == "poked 1");
}

TEST_CASE("the client: a server's answers of the wrong kind are as if not given, never thrown") {
  // The mock's --hostile mode: numbers for strings, strings for booleans, an error that's a
  // string, a request to the client whose method is a number, a schema nested 100 deep.
  mcp::ServerConfig config;
  config.name = "hostile";
  config.enabled = true;
  config.command = {"python3", "-I", std::string(GERYON_TESTS_DIR) + "/mcp_mock_server.py", "--hostile"};
  config.timeout = 20;
  auto client = mcp::Client::connect(config, {}, {.self = {"geryon", "1"}, .probe = 3000ms});
  REQUIRE(client);
  CHECK_FALSE((*client)->modern());
  CHECK((*client)->server().version.empty());
  auto tools = (*client)->list_tools();
  REQUIRE(tools);
  REQUIRE(tools->size() == 2);  // "deep" is nested past looking; a nameless one and a string aren't tools
  CHECK((*tools)[0]["name"] == "echo");
  CHECK((*tools)[1]["name"] == "bare");
  auto echoed = (*client)->call_tool("echo", json::object());
  REQUIRE(echoed);
  CHECK(mcp::result_text(*echoed).ends_with("said"));
  auto bare = (*client)->call_tool("bare", json::object());
  REQUIRE(bare);
  CHECK(mcp::result_text(*bare).empty());
  auto refused = (*client)->call_tool("nope", json::object());
  REQUIRE_FALSE(refused);
  CHECK(refused.error().message.find("an error") != std::string::npos);
  client->reset();

  // And through the chat's external tools: a read-only hint that isn't true is no hint.
  test::TempDir d;
  mcp::ServersFile file;
  file.servers.push_back(config);
  auto external = std::make_shared<ai::ExternalTools>(ai::ExternalTools::Options{
      file, d.path() / "mcp.toml", {}, [](const ai::ExternalTools::Ask&, const std::function<bool()>&) { return ai::ExternalTools::Answer::Once; }, nullptr, "chat",
      {"geryon", "1"}});
  const json offered = external->tools();
  REQUIRE(offered.size() == 2);
  for (const json& t : offered) CHECK(t["writes"] == true);
  CHECK(external->call("hostile__echo", json::object(), {})["result"].get<std::string>().ends_with("said"));
}

TEST_CASE("the client: a program that ends, never answers or keeps its output open is an error in time, and Stop is quick") {
  // Each on a thread of its own: what waits for ever fails here instead of holding the tests.
  struct Tried {
    std::string said;
    Errc code = Errc::Internal;
  };
  const auto tried = [](const std::string& script, int timeout, std::function<bool()> canceled, std::chrono::seconds limit) -> std::optional<Tried> {
    auto done = std::make_shared<std::promise<Tried>>();
    auto answer = done->get_future();
    std::thread([done, script, timeout, canceled] {
      mcp::ServerConfig config;
      config.name = "gone";
      config.command = {"/bin/sh", "-c", script};
      config.timeout = timeout;
      auto client = mcp::Client::connect(config, {}, {.self = {"geryon", "1"}, .probe = 1000ms, .canceled = canceled});
      done->set_value(client ? Tried{"connected", Errc::Internal} : Tried{client.error().message, client.error().code});
    }).detach();
    if (answer.wait_for(limit) != std::future_status::ready) return std::nullopt;
    return answer.get();
  };
  // Ended before the second request goes out: said, with how it ended and what it said.
  const auto ended = tried("echo 'no database here' >&2; exit 3", 20, {}, 15s);
  REQUIRE(ended);
  CHECK(ended->said == "gone: its program ended at once, with exit status 3: no database here");
  const auto silent = tried("exit 0", 20, {}, 15s);
  REQUIRE(silent);
  CHECK(silent->said == "gone: its program ended at once");
  // Its child keeps its output open after it: nothing waits for that to end.
  const auto left = tried("sleep 20 & exit 1", 1, {}, 15s);
  REQUIRE(left);
  CHECK(left->said.starts_with("gone: "));
  // Running, never answering: as long as a call may take, and no longer.
  const auto mute = tried("exec sleep 60", 1, {}, 15s);
  REQUIRE(mute);
  CHECK(mute->said == "gone: no answer in 1 s");
  // Told to stop.
  std::atomic<bool> stop = false;
  std::thread stopper([&] {
    std::this_thread::sleep_for(300ms);
    stop = true;
  });
  const auto stopped = tried("exec sleep 60", 600, [&] { return stop.load(); }, 15s);
  stopper.join();
  REQUIRE(stopped);
  CHECK(stopped->code == Errc::Canceled);
}

TEST_CASE("mcp.toml: servers off until enabled, no secrets in the file") {
  auto parsed = mcp::parse_servers(R"(
[[server]]
name = "docs"
command = ["docs-server", "--quiet"]
env = { TOKEN = "secret:docs" }
always = ["search"]

[[server]]
name = "remote_1"
enabled = true
url = "https://mcp.example/mcp"
bearer = "env:REMOTE_TOKEN"
headers = { X-Team = "re" }
timeout = 30
)", "mcp.toml");
  REQUIRE(parsed);
  REQUIRE(parsed->servers.size() == 2);
  CHECK_FALSE(parsed->servers[0].enabled);
  CHECK(parsed->servers[0].command[1] == "--quiet");
  CHECK(parsed->servers[0].always.contains("search"));
  CHECK(parsed->servers[1].enabled);
  CHECK(parsed->servers[1].timeout == 30);
  auto again = mcp::parse_servers(mcp::to_toml(*parsed), "again");
  REQUIRE(again);
  CHECK(again->servers[1].bearer == "env:REMOTE_TOKEN");
  CHECK(again->servers[0].env.at("TOKEN") == "secret:docs");
  CHECK_FALSE(mcp::parse_servers("[[server]]\nname = \"a\"\nurl = \"http://x/mcp\"\nbearer = \"abc123\"\n", "s"));
  CHECK_FALSE(mcp::parse_servers("[[server]]\nname = \"a\"\nurl = \"http://x/mcp\"\nheaders = { Authorization = \"Bearer x\" }\n", "s"));
  CHECK_FALSE(mcp::parse_servers("[[server]]\nname = \"a__b\"\ncommand = [\"x\"]\n", "s"));
  CHECK_FALSE(mcp::parse_servers("[[server]]\nname = \"a\"\ncommand = [\"x\"]\nurl = \"http://x\"\n", "s"));
  CHECK_FALSE(mcp::parse_servers("[[server]]\nname = \"a\"\n", "s"));
  // What the fuzzer found: a letter outside a string that toml++ asked about whitespace for.
  CHECK_FALSE(mcp::parse_servers("\xca\x91t{", "s"));
  // Inside strings and comments it's only text.
  auto accents = mcp::parse_servers("# \xca\x91\n[[server]]\nname = \"a\"\ncommand = [\"\xc3\xa9\"]\n", "s");
  REQUIRE(accents);
  CHECK(accents->servers[0].command[0] == "\xc3\xa9");
}

namespace {

/// The tools of a pretend program: get reads a value, set writes it into the session's dry run.
class FakeHost final : public ai::ToolHost {
 public:
  Result<json> tools() override {
    return json::array({{{"name", "get"}, {"description", "reads"}, {"parameters", {{"type", "object"}, {"properties", {{"key", {{"type", "string"}}}}}}}, {"writes", false}},
                        {{"name", "set"}, {"description", "writes"}, {"parameters", {{"type", "object"}, {"properties", {{"key", {{"type", "string"}}}, {"value", {{"type", "string"}}}}}}}, {"writes", true}},
                        {{"name", "goto"}, {"description", "moves"}, {"parameters", {{"type", "object"}}}, {"navigates", true}}});
  }
  Result<void> begin(const std::string& session, const std::string&, bool writes) override {
    sessions[session] = {writes, {}};
    return {};
  }
  Result<json> call(const std::string& session, const std::string& name, const json& arguments) override {
    auto it = sessions.find(session);
    if (it == sessions.end()) return json{{"error", "no session"}};
    if (name == "get") {
      const std::string key = arguments.value("key", std::string());
      const auto own = it->second.second.find(key);
      return json{{"result", own != it->second.second.end() ? own->second : program.contains(key) ? program[key] : std::string("(none)")}};
    }
    if (name == "set") {
      if (!it->second.first) return json{{"error", "read only"}};
      it->second.second[arguments.value("key", std::string())] = arguments.value("value", std::string());
      return json{{"result", "set"}};
    }
    return json{{"error", "no tool"}};
  }
  Result<std::string> end(const std::string& session) override {
    auto it = sessions.find(session);
    if (it == sessions.end() || it->second.second.empty()) {
      if (it != sessions.end()) sessions.erase(it);
      return std::string();
    }
    json changes = it->second.second;
    sessions.erase(it);
    return changes.dump();
  }
  std::map<std::string, std::string> program = {{"a", "1"}};
  std::map<std::string, std::pair<bool, std::map<std::string, std::string>>> sessions;
};

}  // namespace

TEST_CASE("the AI tools over MCP: drafts by handle, a legacy session's own, submitted to review") {
  auto host = std::make_shared<FakeHost>();
  std::vector<ai::McpTools::Submitted> submitted;
  ai::McpTools::Hooks hooks;
  hooks.programs = [] { return std::vector<std::string>{"/p/one", "/p/two"}; };
  hooks.default_program = [] { return std::string("/p/one"); };
  hooks.host = [&](const std::string&) -> Result<std::shared_ptr<ai::ToolHost>> { return host; };
  hooks.submit = [&](const ai::McpTools::Submitted& s) -> Result<std::string> {
    submitted.push_back(s);
    return std::string("sent to review");
  };
  auto tools = std::make_shared<ai::McpTools>(hooks);
  const json listed = tools->tools();
  std::set<std::string> names;
  for (const json& t : listed) names.insert(t["name"].get<std::string>());
  CHECK(names == std::set<std::string>{"get", "set", "submit_changes", "discard_changes", "list_drafts", "list_programs"});  // no navigation headless
  const auto set_tool = std::ranges::find_if(listed, [](const json& t) { return t["name"] == "set"; });
  CHECK((*set_tool)["annotations"]["readOnlyHint"] == false);
  CHECK((*set_tool)["inputSchema"]["properties"].contains("draft"));
  CHECK((*set_tool)["description"].get<std::string>().find("draft") != std::string::npos);

  mcp::CallContext modern;
  modern.client = "agent";
  // A write without a draft starts one, which its result names; a read with it sees it, without doesn't.
  auto r = tools->call_tool(modern, "set", {{"key", "a"}, {"value", "2"}});
  REQUIRE(r);
  CHECK_FALSE((*r)["isError"].get<bool>());
  const std::string draft = (*r)["structuredContent"]["draft"];
  CHECK(draft.starts_with("draft-"));
  CHECK((*r)["content"][1]["text"].get<std::string>().find("submit_changes") != std::string::npos);
  CHECK((*tools->call_tool(modern, "get", {{"key", "a"}, {"draft", draft}}))["structuredContent"]["result"] == "2");
  CHECK((*tools->call_tool(modern, "get", {{"key", "a"}}))["content"][0]["text"] == "1");
  // Another write without one: another draft.
  const std::string second = (*tools->call_tool(modern, "set", {{"key", "b"}, {"value", "x"}}))["structuredContent"]["draft"];
  CHECK(second != draft);
  CHECK(tools->drafts().size() == 2);
  r = tools->call_tool(modern, "set", {{"key", "c"}, {"value", "3"}, {"draft", draft}});
  CHECK((*r)["structuredContent"]["draft"] == draft);
  // Errors the model can act on.
  r = tools->call_tool(modern, "get", {{"key", "a"}, {"draft", "draft-gone"}});
  CHECK((*r)["isError"] == true);
  r = tools->call_tool(modern, "get", {{"key", "a"}, {"program", "/p/none"}});
  CHECK((*r)["isError"] == true);
  r = tools->call_tool(modern, "set", {{"key", "a"}, {"value", "9"}, {"draft", draft}, {"program", "/p/two"}});
  CHECK((*r)["isError"] == true);
  CHECK_FALSE(tools->call_tool(modern, "nonesuch", json::object()));
  CHECK((*tools->call_tool(modern, "list_programs", json::object()))["structuredContent"]["programs"][0]["default"] == true);
  CHECK((*tools->call_tool(modern, "list_drafts", json::object()))["structuredContent"]["drafts"].size() == 2);

  // submit_changes: its changes to review, as one; the draft gone after.
  r = tools->call_tool(modern, "submit_changes", {{"draft", draft}, {"title", "renames"}});
  CHECK((*r)["content"][0]["text"] == "sent to review");
  REQUIRE(submitted.size() == 1);
  CHECK(submitted[0].title == "renames");
  CHECK(submitted[0].client == "agent");
  CHECK(submitted[0].program == "/p/one");
  CHECK(json::parse(submitted[0].changes) == json{{"a", "2"}, {"c", "3"}});
  CHECK((*tools->call_tool(modern, "submit_changes", {{"draft", draft}}))["isError"] == true);
  CHECK((*tools->call_tool(modern, "discard_changes", {{"draft", second}}))["isError"] == false);
  CHECK(submitted.size() == 1);
  CHECK(tools->drafts().empty());

  // A legacy session: its writes go into a draft of its own, sent to review as it ends.
  mcp::CallContext legacy;
  legacy.session = "session-1";
  legacy.client = "old";
  const std::string own = (*tools->call_tool(legacy, "set", {{"key", "x"}, {"value", "1"}}))["structuredContent"]["draft"];
  CHECK((*tools->call_tool(legacy, "set", {{"key", "y"}, {"value", "2"}}))["structuredContent"]["draft"] == own);
  CHECK((*tools->call_tool(legacy, "get", {{"key", "x"}}))["structuredContent"]["result"] == "1");  // its reads see it
  CHECK((*tools->call_tool(modern, "get", {{"key", "x"}}))["content"][0]["text"] == "(none)");  // others' don't
  tools->session_ended("session-1");
  REQUIRE(submitted.size() == 2);
  CHECK(json::parse(submitted[1].changes) == json{{"x", "1"}, {"y", "2"}});
  tools->session_ended("session-1");  // once
  CHECK(submitted.size() == 2);

  // Idle drafts go by themselves; an empty one sends nothing; stopping sends the rest.
  (void)tools->call_tool(modern, "set", {{"key", "i"}, {"value", "1"}});
  tools->submit_idle(1h);
  CHECK(submitted.size() == 2);
  tools->submit_idle(0s);
  CHECK(submitted.size() == 3);
  (void)tools->call_tool(modern, "set", {{"key", "j"}, {"value", "1"}});
  tools->submit_all();
  CHECK(submitted.size() == 4);
  CHECK(host->sessions.empty());  // its read session ended too

  // Resources and prompts.
  CHECK(tools->resources().size() == 2);
  CHECK(tools->prompts().size() == ai::actions().size());
  auto prompt = tools->get_prompt(modern, "name", {{"function", "main"}});
  REQUIRE(prompt);
  CHECK((*prompt)["messages"][0]["content"]["text"].get<std::string>().find("submit_changes") != std::string::npos);
  CHECK_FALSE(tools->get_prompt(modern, "name", json::object()));
  // A prompt renamed, asked for by the name it had.
  auto former = tools->get_prompt(modern, "summarise", {{"function", "main"}});
  REQUIRE(former);
  CHECK((*former)["messages"][0]["content"]["text"].get<std::string>().find("Summarize what it does") != std::string::npos);

  // With the window's navigation, its tools are offered too.
  hooks.navigation = true;
  CHECK(ai::McpTools(hooks).tools().size() == listed.size() + 1);
}

namespace {

/// A program's read tools as Geryon's are (get_function, decompile, get_cfg) and its open_view,
/// each answering with what it was asked.
class GraphHost final : public ai::ToolHost {
 public:
  Result<json> tools() override {
    const json function = {{"type", "object"}, {"properties", {{"function", {{"type", "string"}}}}}, {"required", {"function"}}};
    return json::array({{{"name", "get_function"}, {"description", "A function's details."}, {"parameters", function}, {"writes", false}},
                        {{"name", "decompile"}, {"description", "A function as C."}, {"parameters", function}, {"writes", false}},
                        {{"name", "get_cfg"}, {"description", "A function's control flow graph."}, {"parameters", function}, {"writes", false}},
                        {{"name", "open_view"},
                         {"description", "Opens a view."},
                         {"parameters", {{"type", "object"}, {"properties", {{"view", {{"type", "string"}, {"enum", {"listing", "function_graph", "call_graph"}}}}}}}},
                         {"writes", false},
                         {"navigates", true}}});
  }
  Result<void> begin(const std::string&, const std::string&, bool) override { return {}; }
  Result<json> call(const std::string&, const std::string& name, const json& arguments) override {
    asked.emplace_back(name, arguments);
    if (name == "decompile") return json{{"result", {{"c", "int " + arguments.value("function", std::string()) + "(void);"}}}};
    if (name == "get_cfg") {
      return json{{"result", {{"function", arguments.value("function", std::string())}, {"blocks", {{{"start", "00401000"}, {"end", "0040100a"}}}}, {"edges", json::array()}}}};
    }
    return json{{"result", {{"function", arguments.value("function", std::string())}}}};
  }
  Result<std::string> end(const std::string&) override { return std::string(); }
  std::vector<std::pair<std::string, json>> asked;
};

}  // namespace

TEST_CASE("a function's control flow graph over MCP: get_cfg, read-only, and as a resource; open_view's graphs with the window's navigation") {
  auto host = std::make_shared<GraphHost>();
  ai::McpTools::Hooks hooks;
  hooks.programs = [] { return std::vector<std::string>{"/p/one"}; };
  hooks.default_program = [] { return std::string("/p/one"); };
  hooks.host = [&](const std::string&) -> Result<std::shared_ptr<ai::ToolHost>> { return host; };
  auto tools = std::make_shared<ai::McpTools>(hooks);
  const json listed = tools->tools();
  const auto cfg = std::ranges::find_if(listed, [](const json& t) { return t["name"] == "get_cfg"; });
  REQUIRE(cfg != listed.end());
  CHECK((*cfg)["annotations"]["readOnlyHint"] == true);
  CHECK((*cfg)["annotations"]["idempotentHint"] == true);
  CHECK((*cfg)["inputSchema"]["required"] == json{"function"});
  CHECK(std::ranges::none_of(listed, [](const json& t) { return t["name"] == "open_view"; }));  // no navigation headless

  // As a resource beside the function's details and its C, a name percent-encoded.
  const json templates = tools->resource_templates();
  CHECK(std::ranges::any_of(templates, [](const json& t) { return t["uriTemplate"] == "geryon://function/{function}/cfg" && t["mimeType"] == "application/json"; }));
  mcp::CallContext context;
  context.client = "agent";
  auto read = tools->read_resource(context, "geryon://function/std%3A%3Asort/cfg");
  REQUIRE(read);
  CHECK((*read)[0]["mimeType"] == "application/json");
  CHECK(json::parse((*read)[0]["text"].get<std::string>()) ==
        json{{"function", "std::sort"}, {"blocks", {{{"start", "00401000"}, {"end", "0040100a"}}}}, {"edges", json::array()}});
  REQUIRE(!host->asked.empty());
  CHECK(host->asked.back() == std::pair<std::string, json>{"get_cfg", {{"function", "std::sort"}}});
  read = tools->read_resource(context, "geryon://function/main/decompiled");
  REQUIRE(read);
  CHECK((*read)[0]["text"] == "int main(void);");
  read = tools->read_resource(context, "geryon://function/main");
  REQUIRE(read);
  CHECK(host->asked.back().first == "get_function");
  // A call of the tool itself: its result, structured.
  auto called = tools->call_tool(context, "get_cfg", {{"function", "main"}});
  REQUIRE(called);
  CHECK((*called)["isError"] == false);
  CHECK((*called)["structuredContent"]["blocks"][0]["start"] == "00401000");

  // With the window's navigation, open_view and its graphs are offered, and move the view.
  hooks.navigation = true;
  auto window = std::make_shared<ai::McpTools>(hooks);
  const json offered = window->tools();
  const auto open = std::ranges::find_if(offered, [](const json& t) { return t["name"] == "open_view"; });
  REQUIRE(open != offered.end());
  CHECK((*open)["annotations"]["readOnlyHint"] == false);
  CHECK((*open)["inputSchema"]["properties"]["view"]["enum"] == json{"listing", "function_graph", "call_graph"});
  called = window->call_tool(context, "open_view", {{"view", "function_graph"}});
  REQUIRE(called);
  CHECK((*called)["isError"] == false);
  CHECK(host->asked.back() == std::pair<std::string, json>{"open_view", {{"view", "function_graph"}}});
}

TEST_CASE("external servers' tools in the chat: read-only ones run, others ask, always is kept, every call logged") {
  test::TempDir d;
  mcp::ServersFile file;
  mcp::ServerConfig mock;
  mock.name = "mock";
  mock.enabled = true;
  mock.command = {"python3", "-I", std::string(GERYON_TESTS_DIR) + "/mcp_mock_server.py"};
  file.servers.push_back(mock);
  mcp::ServerConfig off = mock;
  off.name = "off";
  off.enabled = false;
  file.servers.push_back(off);
  const std::filesystem::path toml = d.path() / "mcp.toml";
  REQUIRE(mcp::save_servers(file, toml));
  std::vector<ai::ExternalTools::Ask> asked;
  ai::ExternalTools::Answer next = ai::ExternalTools::Answer::Deny;
  auto audit = std::make_shared<ai::AuditLog>(d.path() / "audit.jsonl");
  auto external = std::make_shared<ai::ExternalTools>(ai::ExternalTools::Options{
      file, toml, {}, [&](const ai::ExternalTools::Ask& a, const std::function<bool()>&) {
        asked.push_back(a);
        return next;
      },
      audit, "chat", {"geryon", "1"}});
  CHECK(external->any());
  const json tools = external->tools();
  REQUIRE(tools.size() == 3);  // the enabled server's alone
  const auto named = [&](const char* n) { return *std::ranges::find_if(tools, [&](const json& t) { return t["name"] == n; }); };
  CHECK(named("mock__echo")["writes"] == false);  // read-only: offered always
  CHECK(named("mock__poke")["writes"] == true);   // the rest with Agent alone
  CHECK(named("mock__echo")["description"].get<std::string>().starts_with("(mock, an external MCP server)"));

  CHECK(external->call("mock__echo", {{"text", "hi"}}, {}) == json{{"result", "hi"}});
  CHECK(asked.empty());
  CHECK(external->call("mock__poke", json::object(), {}).contains("error"));  // denied
  REQUIRE(asked.size() == 1);
  CHECK(asked[0].server == "mock");
  CHECK(asked[0].tool == "poke");
  next = ai::ExternalTools::Answer::Once;
  CHECK(external->call("mock__poke", json::object(), {}) == json{{"result", "poked 1"}});
  CHECK(asked.size() == 2);
  next = ai::ExternalTools::Answer::Always;
  CHECK(external->call("mock__poke", json::object(), {}) == json{{"result", "poked 2"}});
  CHECK(asked.size() == 3);
  next = ai::ExternalTools::Answer::Deny;
  CHECK(external->call("mock__poke", json::object(), {}) == json{{"result", "poked 3"}});  // always now: not asked
  CHECK(asked.size() == 3);
  auto kept = mcp::load_servers(toml);
  REQUIRE(kept);
  CHECK(kept->servers[0].always.contains("poke"));
  // The log: a line a call, the denied one too.
  auto log = read_text_file(d.path() / "audit.jsonl");
  REQUIRE(log);
  CHECK(std::ranges::count(*log, '\n') == 5);
  CHECK(log->find("\"kind\":\"mcp_tool\"") != std::string::npos);
  CHECK(log->find("\"error\":\"denied\"") != std::string::npos);

  // Beside the registry's: one host for the agent.
  auto host = std::make_shared<FakeHost>();
  ai::CombinedToolHost combined(host, external);
  auto all = combined.tools();
  REQUIRE(all);
  CHECK(all->size() == 6);
  REQUIRE(combined.begin("s", "test", false));
  CHECK((*combined.call("s", "get", {{"key", "a"}})) == json{{"result", "1"}});
  CHECK((*combined.call("s", "mock__echo", {{"text", "yo"}})) == json{{"result", "yo"}});
  CHECK(ai::ExternalTools::exposed("srv", "a.b/c") == "srv__a_b_c");
  CHECK(ai::ExternalTools::exposed("srv", std::string(80, 'x')).size() == 64);
}

