// An MCP client for the chat's and the agent's external tools, of either era.

#include "geryon/mcp/client.hh"

#include <curl/curl.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <future>
#include <mutex>
#include <set>
#include <sstream>
#include <thread>

#include "geryon/base/file.hh"
#include "geryon/base/json_field.hh"
#include "geryon/base/log.hh"
#include "geryon/base/no_pipe_signal.hh"
#include "geryon/base/paths.hh"
#include "geryon/base/toml.hh"

extern char** environ;

namespace geryon::mcp {

namespace {

using json = nlohmann::json;
using namespace std::chrono_literals;

/// What HTTP mirrors of a request into its headers.
struct Mirrored {
  std::string version;  ///< MCP-Protocol-Version
  bool modern = false;
  std::string method, name;
  std::vector<std::pair<std::string, std::string>> params;  ///< Mcp-Param-<name>
};

std::string base64(std::string_view in) {
  static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  std::size_t i = 0;
  for (; i + 2 < in.size(); i += 3) {
    const unsigned v = (static_cast<unsigned char>(in[i]) << 16) | (static_cast<unsigned char>(in[i + 1]) << 8) | static_cast<unsigned char>(in[i + 2]);
    out += {kAlphabet[(v >> 18) & 63], kAlphabet[(v >> 12) & 63], kAlphabet[(v >> 6) & 63], kAlphabet[v & 63]};
  }
  if (i + 1 == in.size()) {
    const unsigned v = static_cast<unsigned char>(in[i]) << 16;
    out += {kAlphabet[(v >> 18) & 63], kAlphabet[(v >> 12) & 63], '=', '='};
  } else if (i + 2 == in.size()) {
    const unsigned v = (static_cast<unsigned char>(in[i]) << 16) | (static_cast<unsigned char>(in[i + 1]) << 8);
    out += {kAlphabet[(v >> 18) & 63], kAlphabet[(v >> 12) & 63], kAlphabet[(v >> 6) & 63], '='};
  }
  return out;
}

/// A value as a header carries it: plain where it can be, else Base64 between =?base64? and ?=.
std::string header_text(const std::string& value) {
  const bool plain = !value.empty() && value.front() != ' ' && value.front() != '\t' && value.back() != ' ' && value.back() != '\t' &&
                     std::ranges::all_of(value, [](char c) { return (c >= 0x20 && c <= 0x7e) || c == '\t'; }) && !(value.starts_with("=?base64?") && value.ends_with("?="));
  return plain ? value : "=?base64?" + base64(value) + "?=";
}

bool token_char(char c) { return std::isalnum(static_cast<unsigned char>(c)) || std::string_view("!#$%&'*+-.^_`|~").find(c) != std::string_view::npos; }

/// A tool's x-mcp-header annotations: each header's name and the property path it reads. None
/// where they break the specification's rules (the tool is left out then).
struct HeaderParam {
  std::string name;
  std::vector<std::string> path;
};

// How deep a tool's schema is looked into: a server's schema is its own to send, and a walk
// as deep as it's nested would run out of stack first.
constexpr int kDeepestSchema = 64;

/// The x-mcp-header annotations in a schema; -1 if it's deeper than looked into.
int count_annotations(const json& j, int depth = 0) {
  if (depth > kDeepestSchema) return -1;
  int n = 0;
  const auto add = [&](const json& v) {
    const int more = count_annotations(v, depth + 1);
    n = n < 0 || more < 0 ? -1 : n + more;
  };
  if (j.is_object()) {
    for (const auto& [key, value] : j.items()) {
      if (key == "x-mcp-header" && n >= 0) ++n;
      add(value);
    }
  } else if (j.is_array()) {
    for (const json& v : j) add(v);
  }
  return n;
}

std::optional<std::vector<HeaderParam>> header_params(const json& schema, std::string& why) {
  std::vector<HeaderParam> out;
  std::set<std::string> seen;
  const std::function<bool(const json&, std::vector<std::string>)> walk = [&](const json& s, std::vector<std::string> path) {
    if (static_cast<int>(path.size()) > kDeepestSchema) {
      why = "its schema is nested more than " + std::to_string(kDeepestSchema) + " deep";
      return false;
    }
    if (!s.is_object() || !s.contains("properties") || !s["properties"].is_object()) return true;
    for (const auto& [key, prop] : s["properties"].items()) {
      std::vector<std::string> here = path;
      here.push_back(key);
      if (prop.is_object() && prop.contains("x-mcp-header")) {
        const json& h = prop["x-mcp-header"];
        if (!h.is_string() || h.get<std::string>().empty() || !std::ranges::all_of(h.get<std::string>(), token_char)) {
          why = key + "'s x-mcp-header isn't a header name";
          return false;
        }
        const std::string type = json_field(prop, "type", "");
        if (type != "string" && type != "integer" && type != "boolean") {
          why = key + "'s x-mcp-header is on a " + (type.empty() ? std::string("untyped") : type) + " parameter";
          return false;
        }
        std::string folded = h.get<std::string>();
        for (char& c : folded) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (!seen.insert(folded).second) {
          why = "two parameters mirror into Mcp-Param-" + h.get<std::string>();
          return false;
        }
        out.push_back({h.get<std::string>(), here});
      }
      if (!walk(prop, here)) return false;
    }
    return true;
  };
  if (!walk(schema, {})) return std::nullopt;
  if (const int n = count_annotations(schema); n < 0) {
    why = "its schema is nested more than " + std::to_string(kDeepestSchema) + " deep";
    return std::nullopt;
  } else if (n != static_cast<int>(out.size())) {
    why = "an x-mcp-header isn't reached by properties alone";
    return std::nullopt;
  }
  return out;
}

}  // namespace

// --- mcp.toml ---------------------------------------------------------------------------------

bool valid_server_name(std::string_view name) {
  return !name.empty() && name.size() <= 32 && std::ranges::all_of(name, [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_'; }) &&
         name.find("__") == std::string_view::npos;
}

std::filesystem::path servers_path() { return paths::user_config_dir() / "mcp.toml"; }

Result<ServersFile> parse_servers(std::string_view text, std::string_view source) {
  const auto bad = [&](const std::string& why) { return Error{Errc::Parse, std::string(source) + ": " + why}; };
  toml::table root;
  try {
    root = toml::parse(text, source);
  } catch (const toml::parse_error& e) {
    const auto& where = e.source().begin;
    return std::unexpected(bad("line " + std::to_string(where.line) + ", column " + std::to_string(where.column) + ": " + std::string(e.description())));
  }
  ServersFile out;
  std::set<std::string> names;
  const toml::node* list = root.get("server");
  if (list == nullptr) return out;
  const toml::array* tables = list->as_array();
  if (tables == nullptr) return std::unexpected(bad("server is [[server]] tables"));
  const auto strings = [&](const toml::table& t, const char* key, std::map<std::string, std::string>& into, const std::string& who) -> Result<void> {
    const toml::node* n = t.get(key);
    if (n == nullptr) return {};
    const toml::table* m = n->as_table();
    if (m == nullptr) return std::unexpected(bad(who + "'s " + key + " is a table of names and values"));
    for (const auto& [k, v] : *m) {
      if (!v.is_string()) return std::unexpected(bad(who + "'s " + key + "." + std::string(k.str()) + " is text"));
      into[std::string(k.str())] = v.as_string()->get();
    }
    return {};
  };
  for (const toml::node& node : *tables) {
    const toml::table* t = node.as_table();
    if (t == nullptr) return std::unexpected(bad("server is [[server]] tables"));
    ServerConfig s;
    if (const auto* v = t->get_as<std::string>("name")) s.name = v->get();
    if (!valid_server_name(s.name)) return std::unexpected(bad("a server's name is up to 32 letters, digits, - and _ (no __): " + s.name));
    if (!names.insert(s.name).second) return std::unexpected(bad("two servers are called " + s.name));
    if (const auto* v = t->get_as<bool>("enabled")) s.enabled = v->get();
    if (const toml::node* c = t->get("command")) {
      const toml::array* parts = c->as_array();
      if (parts == nullptr) return std::unexpected(bad(s.name + "'s command is a list: the program, then its arguments"));
      for (const toml::node& p : *parts) {
        if (!p.is_string()) return std::unexpected(bad(s.name + "'s command is text"));
        s.command.push_back(p.as_string()->get());
      }
    }
    if (const auto* v = t->get_as<std::string>("url")) s.url = v->get();
    if (s.command.empty() == s.url.empty()) return std::unexpected(bad(s.name + " has a command (stdio) or a url (HTTP), one of them"));
    if (!s.url.empty() && !s.url.starts_with("http://") && !s.url.starts_with("https://")) return std::unexpected(bad(s.name + "'s url is http:// or https://"));
    if (const auto* v = t->get_as<std::string>("cwd")) s.cwd = v->get();
    if (auto r = strings(*t, "env", s.env, s.name); !r) return std::unexpected(r.error());
    if (auto r = strings(*t, "headers", s.headers, s.name); !r) return std::unexpected(r.error());
    if (const auto* v = t->get_as<std::string>("bearer")) {
      s.bearer = v->get();
      if (!s.bearer.starts_with("secret:") && !s.bearer.starts_with("env:")) {
        return std::unexpected(bad(s.name + "'s bearer is a token itself: a token isn't kept in a file; give \"secret:<name>\" or \"env:<NAME>\""));
      }
    }
    for (const auto& [k, v] : s.headers) {
      std::string folded = k;
      for (char& ch : folded) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
      if (folded == "authorization") return std::unexpected(bad(s.name + "'s Authorization goes in bearer = \"secret:<name>\", not in a file's headers"));
    }
    if (const auto* v = t->get_as<std::int64_t>("timeout")) s.timeout = static_cast<int>(std::clamp<std::int64_t>(v->get(), 1, 3600));
    if (const toml::node* a = t->get("always")) {
      const toml::array* tools = a->as_array();
      if (tools == nullptr) return std::unexpected(bad(s.name + "'s always is a list of tools' names"));
      for (const toml::node& p : *tools) {
        if (p.is_string()) s.always.insert(p.as_string()->get());
      }
    }
    out.servers.push_back(std::move(s));
  }
  return out;
}

Result<ServersFile> load_servers(const std::filesystem::path& path) {
  auto text = read_text_file(path);
  if (!text) {
    if (text.error().code == Errc::NotFound) return ServersFile{};
    return std::unexpected(text.error());
  }
  return parse_servers(*text, path.string());
}

std::string to_toml(const ServersFile& file) {
  toml::table root;
  toml::array list;
  for (const ServerConfig& s : file.servers) {
    toml::table t;
    t.insert_or_assign("name", s.name);
    t.insert_or_assign("enabled", s.enabled);
    if (!s.command.empty()) {
      toml::array c;
      for (const std::string& p : s.command) c.push_back(p);
      t.insert_or_assign("command", std::move(c));
    }
    if (!s.url.empty()) t.insert_or_assign("url", s.url);
    if (!s.cwd.empty()) t.insert_or_assign("cwd", s.cwd);
    const auto table = [](const std::map<std::string, std::string>& m) {
      toml::table out;
      for (const auto& [k, v] : m) out.insert_or_assign(k, v);
      return out;
    };
    if (!s.env.empty()) t.insert_or_assign("env", table(s.env));
    if (!s.headers.empty()) t.insert_or_assign("headers", table(s.headers));
    if (!s.bearer.empty()) t.insert_or_assign("bearer", s.bearer);
    if (s.timeout != 60) t.insert_or_assign("timeout", static_cast<std::int64_t>(s.timeout));
    if (!s.always.empty()) {
      toml::array a;
      for (const std::string& tool : s.always) a.push_back(tool);
      t.insert_or_assign("always", std::move(a));
    }
    list.push_back(std::move(t));
  }
  if (!list.empty()) root.insert_or_assign("server", std::move(list));
  std::ostringstream out;
  out << "# External MCP servers whose tools Geryon's chat and agent may use. Each is off until\n"
         "# enabled; tools it marks read-only run without asking, others ask, and \"always\" lists those\n"
         "# let without asking. A secret is never kept here: give \"secret:<name>\" or \"env:<NAME>\".\n\n";
  out << root << "\n";
  return out.str();
}

Result<void> save_servers(const ServersFile& file, const std::filesystem::path& path) { return write_file_atomic(path, to_toml(file)); }

// --- Channels ---------------------------------------------------------------------------------

struct Client::Channel {
  virtual ~Channel() = default;
  /// Sends a request: its response, a JSON-RPC message (an error one too). An HTTP error without
  /// a JSON-RPC body is an error of its own.
  [[nodiscard]] virtual Result<json> exchange(const json& message, const Mirrored& mirrored, std::chrono::milliseconds timeout, const std::function<bool()>& canceled) = 0;
  virtual void notify(const json& message, const Mirrored& mirrored) = 0;
};

namespace {

class StdioChannel final : public Client::Channel {
 public:
  static Result<std::unique_ptr<StdioChannel>> spawn(const ServerConfig& config, const std::map<std::string, std::string>& env) {
    int in[2], out[2], err[2], wake[2];
    for (int* pair : {in, out, err, wake}) {
      if (::pipe2(pair, O_CLOEXEC) != 0) return fail(Errc::Io, std::string("pipe: ") + std::strerror(errno));
    }
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, in[0], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, err[1], STDERR_FILENO);
    if (!config.cwd.empty()) posix_spawn_file_actions_addchdir_np(&actions, paths::expand_user(config.cwd).c_str());
    std::vector<std::string> environment;
    for (char** e = environ; *e != nullptr; ++e) {
      const std::string_view entry(*e);
      if (!env.contains(std::string(entry.substr(0, entry.find('='))))) environment.emplace_back(entry);
    }
    for (const auto& [k, v] : env) environment.push_back(k + "=" + v);
    std::vector<char*> envp, argv;
    for (std::string& e : environment) envp.push_back(e.data());
    envp.push_back(nullptr);
    std::vector<std::string> command = config.command;
    command[0] = paths::expand_user(command[0]).string();
    for (std::string& a : command) argv.push_back(a.data());
    argv.push_back(nullptr);
    pid_t pid = 0;
    const int spawned = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), envp.data());
    posix_spawn_file_actions_destroy(&actions);
    ::close(in[0]);
    ::close(out[1]);
    ::close(err[1]);
    if (spawned != 0) {
      for (const int fd : {in[1], out[0], err[0], wake[0], wake[1]}) ::close(fd);
      return fail(Errc::NotFound, "can't run " + config.command[0] + ": " + std::strerror(spawned));
    }
    auto channel = std::unique_ptr<StdioChannel>(new StdioChannel());
    channel->pid_ = pid;
    channel->to_ = in[1];
    channel->from_ = out[0];
    channel->err_ = err[0];
    channel->wake_ = wake[0];
    channel->waker_ = wake[1];
    ::fcntl(channel->to_, F_SETFL, O_NONBLOCK);  // written as it's read, so what never reads doesn't hold this
    channel->reader_ = std::thread([c = channel.get()] { c->read(); });
    channel->err_reader_ = std::thread([c = channel.get()] { c->read_errors(); });
    return channel;
  }

  ~StdioChannel() override {
    // Its input closed first, as the specification asks, then a while to go, then signals.
    closing_ = true;
    {
      std::lock_guard lock(write_mutex_);
      ::close(to_);
      to_ = -1;
    }
    bool gone = false;
    const auto wait = [&] {
      for (int i = 0; i < 40 && !gone; ++i) {
        gone = ::waitpid(pid_, nullptr, WNOHANG) == pid_;
        if (!gone) std::this_thread::sleep_for(50ms);
      }
    };
    wait();
    if (!gone) {
      ::kill(pid_, SIGTERM);
      wait();
    }
    if (!gone) {
      ::kill(pid_, SIGKILL);
      ::waitpid(pid_, nullptr, 0);
    }
    // A program it started may keep its output open for as long as it likes: not waited for.
    ::close(waker_);
    reader_.join();
    err_reader_.join();
    for (const int fd : {from_, err_, wake_}) ::close(fd);
  }

  Result<json> exchange(const json& message, const Mirrored&, std::chrono::milliseconds timeout, const std::function<bool()>& canceled) override {
    const std::string key = message["id"].dump();
    auto promise = std::make_shared<std::promise<Result<json>>>();
    auto answer = promise->get_future();
    {
      std::lock_guard lock(mutex_);
      if (ended_) return fail(Errc::Io, why_ended());
      waiting_[key] = promise;
    }
    const auto until = std::chrono::steady_clock::now() + timeout;
    bool stopped = false;
    const auto over = [&] {
      stopped = canceled && canceled();
      return stopped || std::chrono::steady_clock::now() > until;
    };
    const bool sent = write(message, over);
    if (sent) {
      while (answer.wait_for(50ms) != std::future_status::ready) {
        if (over()) break;
      }
    } else if (!stopped) {
      // It doesn't read any more. When that's because it ended, how it ended says more.
      (void)answer.wait_for(1s);
    }
    if (answer.wait_for(0s) == std::future_status::ready) return answer.get();
    {
      std::lock_guard lock(mutex_);
      waiting_.erase(key);
    }
    if (sent) write({{"jsonrpc", "2.0"}, {"method", "notifications/cancelled"}, {"params", {{"requestId", message["id"]}, {"reason", stopped ? "stopped" : "timed out"}}}});
    if (stopped) return fail(Errc::Canceled, "stopped");
    if (!sent) return fail(Errc::Io, "its program doesn't read what it's sent" + last_words());
    return fail(Errc::Io, "no answer in " + std::to_string(timeout.count() / 1000) + " s" + last_words());
  }

  void notify(const json& message, const Mirrored&) override { (void)write(message); }

 private:
  StdioChannel() = default;

  /// The end of what it wrote to its standard error, after a colon; nothing if it said nothing.
  std::string last_words() const {
    std::lock_guard lock(mutex_);
    return last_words_held();
  }
  /// The same with the lock held.
  std::string last_words_held() const {
    std::string_view said = errors_;
    while (!said.empty() && std::isspace(static_cast<unsigned char>(said.back()))) said.remove_suffix(1);
    if (said.size() > 400) said.remove_prefix(said.size() - 400);
    while (!said.empty() && std::isspace(static_cast<unsigned char>(said.front()))) said.remove_prefix(1);
    return said.empty() ? std::string() : ": " + std::string(said);
  }
  /// Why there's nothing more to be had from it: how it ended, and its last words (the lock held).
  std::string why_ended() const { return ended_how_ + last_words_held(); }

  /// Sends a message; false once the program doesn't read any more, or when `over` says to give up
  /// (without one, after a second).
  bool write(const json& message, const std::function<bool()>& over = {}) {
    const std::string line = message.dump(-1, ' ', false, json::error_handler_t::replace) + "\n";
    const auto until = std::chrono::steady_clock::now() + 1s;
    const auto give_up = [&] { return closing_ || (over ? over() : std::chrono::steady_clock::now() > until); };
    const NoPipeSignal no_signal;
    std::lock_guard lock(write_mutex_);
    std::string_view rest = line;
    while (!rest.empty() && to_ >= 0 && !broken_) {
      const ssize_t n = ::write(to_, rest.data(), rest.size());
      if (n > 0) {
        rest.remove_prefix(static_cast<std::size_t>(n));
        continue;
      }
      if (n < 0 && errno == EINTR) continue;
      // Full until it reads: a while, then asked again. Half a line sent, nothing after it can be read.
      pollfd room{to_, POLLOUT, 0};
      if (n < 0 && errno == EAGAIN && !give_up() && ::poll(&room, 1, 50) >= 0) continue;
      broken_ = rest.size() < line.size();
      return false;
    }
    return rest.empty();
  }

  /// What `fd` has to read, waiting for it; 0 or less at its end, and once the channel goes.
  ssize_t next(int fd, char* into, std::size_t size) const {
    while (true) {
      pollfd ready[2] = {{wake_, POLLIN, 0}, {fd, POLLIN, 0}};
      if (::poll(ready, 2, -1) < 0) {
        if (errno == EINTR) continue;
        return -1;
      }
      if (ready[0].revents != 0) return 0;
      const ssize_t n = ::read(fd, into, size);
      if (n >= 0 || errno != EINTR) return n;
    }
  }

  void read() {
    std::string buffer;
    char chunk[65536];
    while (true) {
      const ssize_t n = next(from_, chunk, sizeof chunk);
      if (n <= 0) break;
      buffer.append(chunk, static_cast<std::size_t>(n));
      std::size_t start = 0;
      for (std::size_t end; (end = buffer.find('\n', start)) != std::string::npos; start = end + 1) {
        const json message = json::parse(std::string_view(buffer).substr(start, end - start), nullptr, false);
        if (!message.is_object()) continue;
        if (message.contains("method")) {
          // A legacy server asking something of the client: nothing it offers.
          if (is_request(message)) write(error_response(message["id"], codes::kMethodNotFound, "Geryon's client offers no " + json_field(message, "method", "")));
          continue;
        }
        if (!message.contains("id")) continue;
        std::shared_ptr<std::promise<Result<json>>> promise;
        {
          std::lock_guard lock(mutex_);
          answered_ = true;
          const auto it = waiting_.find(message["id"].dump());
          if (it == waiting_.end()) continue;
          promise = it->second;
          waiting_.erase(it);
        }
        promise->set_value(message);
      }
      buffer.erase(0, start);
    }
    // Its last words are part of why: a moment for them, and for it to be gone.
    std::unique_lock lock(mutex_);
    words_over_.wait_for(lock, 500ms, [this] { return errors_ended_; });
    ended_how_ = how_it_ended();
    ended_ = true;
    for (auto& [key, promise] : waiting_) promise->set_value(fail(Errc::Io, why_ended()));
    waiting_.clear();
  }

  /// "its program ended at once, with exit status 1": the lock held, and the program left for the destructor to collect.
  std::string how_it_ended() const {
    siginfo_t info{};
    for (int i = 0; i < 10 && info.si_pid == 0; ++i) {
      if (i > 0) std::this_thread::sleep_for(20ms);
      if (::waitid(P_PID, static_cast<id_t>(pid_), &info, WEXITED | WNOHANG | WNOWAIT) != 0) break;
    }
    if (info.si_pid == 0) return "its program closed its output";
    std::string how = answered_ ? "its program has ended" : std::chrono::steady_clock::now() - started_ < 5s ? "its program ended at once" : "its program ended without an answer";
    if (info.si_code != CLD_EXITED) how += std::string(", killed by ") + ::strsignal(info.si_status);
    else if (info.si_status != 0) how += ", with exit status " + std::to_string(info.si_status);
    return how;
  }

  void read_errors() {
    char chunk[4096];
    while (true) {
      const ssize_t n = next(err_, chunk, sizeof chunk);
      std::lock_guard lock(mutex_);
      if (n <= 0) {
        errors_ended_ = true;
        break;
      }
      errors_.append(chunk, static_cast<std::size_t>(n));
      if (errors_.size() > 8192) errors_.erase(0, errors_.size() - 4096);
    }
    words_over_.notify_all();
  }

  pid_t pid_ = 0;
  int to_ = -1, from_ = -1, err_ = -1;
  int wake_ = -1, waker_ = -1;  ///< the readers wait on wake_ too: closing waker_ ends them
  const std::chrono::steady_clock::time_point started_ = std::chrono::steady_clock::now();
  std::thread reader_, err_reader_;
  std::atomic<bool> closing_ = false;
  std::mutex write_mutex_;  ///< to_ and broken_
  bool broken_ = false;     ///< a line was left half sent
  mutable std::mutex mutex_;  ///< the rest
  std::condition_variable words_over_;
  std::map<std::string, std::shared_ptr<std::promise<Result<json>>>> waiting_;
  std::string errors_;
  bool errors_ended_ = false;
  bool answered_ = false;
  bool ended_ = false;
  std::string ended_how_;
};

class HttpChannel final : public Client::Channel {
 public:
  HttpChannel(std::string url, std::vector<std::string> headers) : url_(std::move(url)), headers_(std::move(headers)) {
    static std::once_flag once;
    std::call_once(once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
  }

  ~HttpChannel() override {
    if (!session_.empty()) (void)post({}, "DELETE", {}, 5s, {});  // a legacy session ended
  }

  Result<json> exchange(const json& message, const Mirrored& mirrored, std::chrono::milliseconds timeout, const std::function<bool()>& canceled) override {
    auto got = post(message.dump(-1, ' ', false, json::error_handler_t::replace), "POST", mirrored, timeout, canceled);
    if (!got) return std::unexpected(got.error());
    if (message.value("method", std::string()) == "initialize" && !got->session.empty()) session_ = got->session;
    // A JSON-RPC answer whatever the status: an error one tells a modern server from a legacy one.
    if (got->type.find("text/event-stream") != std::string::npos) {
      for (const json& m : events(got->body)) {
        if (m.is_object() && m.contains("id") && m["id"] == message["id"]) return m;
      }
      return fail(Errc::Io, "the server's stream ended without an answer (HTTP " + std::to_string(got->status) + ")");
    }
    const json body = json::parse(got->body, nullptr, false);
    if (body.is_object() && (body.contains("result") || body.contains("error"))) return body;
    return fail(Errc::Io, "HTTP " + std::to_string(got->status) + (got->body.empty() ? std::string() : ": " + got->body.substr(0, 200)));
  }

  void notify(const json& message, const Mirrored& mirrored) override { (void)post(message.dump(), "POST", mirrored, 10s, {}); }

 private:
  struct Got {
    long status = 0;
    std::string type, session, body;
  };

  static std::vector<json> events(const std::string& body) {
    std::vector<json> out;
    std::string data;
    std::size_t at = 0;
    while (at <= body.size()) {
      std::size_t end = body.find('\n', at);
      if (end == std::string::npos) end = body.size();
      std::string line = body.substr(at, end - at);
      if (!line.empty() && line.back() == '\r') line.pop_back();
      if (line.empty()) {
        if (!data.empty()) out.push_back(json::parse(data, nullptr, false));
        data.clear();
      } else if (line.starts_with("data:")) {
        data += (data.empty() ? "" : "\n") + line.substr(line.size() > 5 && line[5] == ' ' ? 6 : 5);
      }
      at = end + 1;
    }
    if (!data.empty()) out.push_back(json::parse(data, nullptr, false));
    return out;
  }

  Result<Got> post(const std::string& body, const char* verb, const Mirrored& mirrored, std::chrono::milliseconds timeout, const std::function<bool()>& canceled) {
    CURL* curl = curl_easy_init();
    if (curl == nullptr) return fail(Errc::Internal, "curl couldn't start");
    Got got;
    curl_slist* list = nullptr;
    const auto add = [&](const std::string& h) { list = curl_slist_append(list, h.c_str()); };
    add("Content-Type: application/json");
    add("Accept: application/json, text/event-stream");
    if (!mirrored.version.empty()) add("MCP-Protocol-Version: " + mirrored.version);
    if (mirrored.modern) {
      if (!mirrored.method.empty()) add("Mcp-Method: " + mirrored.method);
      if (!mirrored.name.empty()) add("Mcp-Name: " + header_text(mirrored.name));
      for (const auto& [name, value] : mirrored.params) add("Mcp-Param-" + name + ": " + value);
    } else if (!session_.empty()) {
      add("Mcp-Session-Id: " + session_);
    }
    for (const std::string& h : headers_) add(h);
    curl_easy_setopt(curl, CURLOPT_URL, url_.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, verb);
    if (std::string_view(verb) == "POST") {
      curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
      curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    }
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, list);
    char why[CURL_ERROR_SIZE] = "";
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, why);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, static_cast<long>(timeout.count()));
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 10000L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, +[](char* data, std::size_t size, std::size_t n, void* user) {
      static_cast<Got*>(user)->body.append(data, size * n);
      return size * n;
    });
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &got);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, +[](char* data, std::size_t size, std::size_t n, void* user) {
      std::string line(data, size * n);
      const std::size_t colon = line.find(':');
      if (colon != std::string::npos) {
        std::string name = line.substr(0, colon);
        for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ')) value.erase(0, 1);
        while (!value.empty() && (value.back() == '\r' || value.back() == '\n' || value.back() == ' ')) value.pop_back();
        if (name == "content-type") static_cast<Got*>(user)->type = value;
        if (name == "mcp-session-id") static_cast<Got*>(user)->session = value;
      }
      return size * n;
    });
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &got);
    const std::function<bool()>* stop = canceled ? &canceled : nullptr;
    curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl, CURLOPT_XFERINFODATA, stop);
    curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, +[](void* user, curl_off_t, curl_off_t, curl_off_t, curl_off_t) -> int {
      const auto* s = static_cast<const std::function<bool()>*>(user);
      return s != nullptr && (*s)() ? 1 : 0;
    });
    const CURLcode code = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &got.status);
    curl_slist_free_all(list);
    curl_easy_cleanup(curl);
    if (code == CURLE_ABORTED_BY_CALLBACK) return fail(Errc::Canceled, "stopped");
    if (code != CURLE_OK) return fail(Errc::Io, why[0] != '\0' ? why : curl_easy_strerror(code));
    return got;
  }

  std::string url_;
  std::vector<std::string> headers_;
  std::string session_;
};

}  // namespace

// --- The client ------------------------------------------------------------------------------

Client::~Client() = default;
bool Client::modern() const { return modern_; }
const std::string& Client::version() const { return version_; }
const Implementation& Client::server() const { return server_; }

Result<json> Client::request(const std::string& method, json params, std::chrono::milliseconds timeout, const std::function<bool()>& canceled) {
  static std::atomic<long long> next{1};
  Mirrored mirrored;
  mirrored.version = version_;
  mirrored.modern = modern_;
  mirrored.method = method;
  if (method == "tools/call" || method == "prompts/get") mirrored.name = params.value("name", std::string());
  if (method == "resources/read") mirrored.name = params.value("uri", std::string());
  if (modern_) {
    params["_meta"][kMetaVersion] = std::string(kModern);
    params["_meta"][kMetaClientInfo] = {{"name", options_.self.name}, {"version", options_.self.version}};
    params["_meta"][kMetaClientCapabilities] = json::object();
    // A tool's parameters it asks mirrored into headers (x-mcp-header).
    if (method == "tools/call") {
      if (const auto it = schemas_.find(mirrored.name); it != schemas_.end()) {
        std::string why;
        for (const HeaderParam& h : header_params(it->second, why).value_or(std::vector<HeaderParam>{})) {
          const json* v = &params["arguments"];
          for (const std::string& step : h.path) v = v->is_object() && v->contains(step) ? &(*v)[step] : nullptr;
          if (v == nullptr || v->is_null()) continue;
          mirrored.params.emplace_back(h.name, v->is_string() ? header_text(v->get<std::string>()) : v->is_boolean() ? (v->get<bool>() ? "true" : "false") : v->dump());
        }
      }
    }
  }
  const json message = {{"jsonrpc", "2.0"}, {"id", next++}, {"method", method}, {"params", std::move(params)}};
  auto answer = channel_->exchange(message, mirrored, timeout, canceled);
  if (!answer) return std::unexpected(answer.error().code == Errc::Canceled ? answer.error() : Error{answer.error().code, server_.name + ": " + answer.error().message});
  if (answer->contains("error")) {
    const json& e = (*answer)["error"];
    return fail(Errc::InvalidArgument, server_.name + ": " + json_field(e, "message", "an error") +
                                           (e.is_object() && e.contains("code") ? " (" + e["code"].dump() + ")" : std::string()));
  }
  return json_field<json>(*answer, "result", json::object());
}

Result<std::unique_ptr<Client>> Client::connect(const ServerConfig& config, const Secret& secret, Options options) {
  std::unique_ptr<Client> client(new Client());
  client->options_ = std::move(options);
  client->timeout_ = config.timeout;
  client->server_.name = config.name;
  const auto resolve = [&](const std::string& value) -> Result<std::string> {
    if ((value.starts_with("secret:") || value.starts_with("env:")) && secret) return secret(value);
    return value;
  };
  if (!config.command.empty()) {
    std::map<std::string, std::string> env;
    for (const auto& [k, v] : config.env) {
      auto r = resolve(v);
      if (!r) return std::unexpected(Error{r.error().code, config.name + "'s " + k + ": " + r.error().message});
      env[k] = *r;
    }
    auto channel = StdioChannel::spawn(config, env);
    if (!channel) return std::unexpected(Error{channel.error().code, config.name + ": " + channel.error().message});
    client->channel_ = std::move(*channel);
  } else {
    std::vector<std::string> headers;
    for (const auto& [k, v] : config.headers) headers.push_back(k + ": " + v);
    if (!config.bearer.empty()) {
      auto token = resolve(config.bearer);
      if (!token) return std::unexpected(Error{token.error().code, config.name + "'s bearer: " + token.error().message});
      headers.push_back("Authorization: Bearer " + *token);
    }
    client->channel_ = std::make_unique<HttpChannel>(config.url, std::move(headers));
  }

  // Which era: server/discover as a modern client; an answer, or a modern error, is a modern
  // server; anything else, or nothing in a while, a legacy one.
  {
    Mirrored mirrored{std::string(kModern), true, "server/discover", {}, {}};
    json probe = {{"jsonrpc", "2.0"},
                  {"id", "discover"},
                  {"method", "server/discover"},
                  {"params",
                   {{"_meta",
                     {{kMetaVersion, std::string(kModern)},
                      {kMetaClientInfo, {{"name", client->options_.self.name}, {"version", client->options_.self.version}}},
                      {kMetaClientCapabilities, json::object()}}}}}};
    auto answer = client->channel_->exchange(probe, mirrored, config.command.empty() ? std::chrono::milliseconds(config.timeout * 1000) : client->options_.probe, client->options_.canceled);
    if (answer && answer->contains("result")) {
      const json& r = (*answer)["result"];
      const json versions = json_array(r, "supportedVersions");
      if (std::ranges::find(versions, json(std::string(kModern))) != versions.end()) {
        client->modern_ = true;
        client->version_ = std::string(kModern);
        client->server_.version = json_field(json_object(json_object(r, "_meta"), kMetaServerInfo), "version", "");
        return client;
      }
    }
    if (answer && answer->contains("error")) {
      const int code = json_field(json_object(*answer, "error"), "code", 0);
      if (code == codes::kUnsupportedVersion || code == codes::kHeaderMismatch || code == codes::kMissingClientCapability) {
        const json supported = json_array(json_object(json_object(*answer, "error"), "data"), "supported");
        // A modern server: one of the legacy versions it may still take, else it can't be spoken to.
        bool legacy = false;
        for (const json& v : supported) legacy = legacy || (v.is_string() && std::ranges::find(legacy_versions(), v.get<std::string>()) != legacy_versions().end());
        if (!legacy) return fail(Errc::Unsupported, config.name + " speaks MCP " + supported.dump() + ", none of which Geryon does");
      }
    }
    if (!answer && answer.error().code != Errc::Io) return std::unexpected(answer.error());
  }
  // Legacy: initialize, then initialized.
  client->version_ = legacy_versions().front();
  Mirrored mirrored{std::string(), false, "initialize", {}, {}};
  json init_params = json::object();
  init_params["protocolVersion"] = legacy_versions().front();
  init_params["capabilities"] = json::object();
  init_params["clientInfo"] = {{"name", client->options_.self.name}, {"version", client->options_.self.version}};
  const json init = {{"jsonrpc", "2.0"}, {"id", "initialize"}, {"method", "initialize"}, {"params", std::move(init_params)}};
  auto answer = client->channel_->exchange(init, mirrored, std::chrono::milliseconds(config.timeout * 1000), client->options_.canceled);
  if (!answer) return std::unexpected(Error{answer.error().code, config.name + ": " + answer.error().message});
  if (answer->contains("error")) return fail(Errc::Unsupported, config.name + " refused to start: " + json_field(json_object(*answer, "error"), "message", ""));
  const json result = json_object(*answer, "result");
  const std::string agreed = json_field(result, "protocolVersion", "");
  if (std::ranges::find(legacy_versions(), agreed) == legacy_versions().end()) return fail(Errc::Unsupported, config.name + " speaks MCP " + agreed + ", which Geryon doesn't");
  client->version_ = agreed;
  client->server_.version = json_field(json_object(result, "serverInfo"), "version", "");
  client->channel_->notify({{"jsonrpc", "2.0"}, {"method", "notifications/initialized"}}, {agreed, false, "notifications/initialized", {}, {}});
  return client;
}

Result<json> Client::list_tools() {
  json out = json::array();
  std::string cursor;
  for (int page = 0; page < 100; ++page) {
    json params = json::object();
    if (!cursor.empty()) params["cursor"] = cursor;
    auto r = request("tools/list", std::move(params), std::chrono::milliseconds(timeout_ * 1000), options_.canceled);
    if (!r) return std::unexpected(r.error());
    for (const json& t : json_array(*r, "tools")) {
      if (!t.is_object() || !t.contains("name") || !t["name"].is_string()) continue;
      std::string why;
      const json schema = json_object(t, "inputSchema");
      if (!header_params(schema, why)) {
        log_warn("mcp", "{}'s tool {} is left out: {}", server_.name, t["name"].get<std::string>(), why);
        continue;
      }
      schemas_[t["name"]] = schema;
      out.push_back(t);
    }
    cursor = json_field(*r, "nextCursor", "");
    if (cursor.empty()) break;
  }
  return out;
}

Result<json> Client::call_tool(const std::string& name, const json& arguments, const std::function<bool()>& canceled) {
  return request("tools/call", {{"name", name}, {"arguments", arguments}}, std::chrono::milliseconds(timeout_ * 1000), canceled);
}

std::string result_text(const json& result) {
  std::string out;
  for (const json& c : json_array(result, "content")) {
    if (!c.is_object()) continue;
    const std::string type = json_field(c, "type", "");
    std::string piece = type == "text" ? json_field(c, "text", "") : type == "resource_link" ? "(a link to " + json_field(c, "uri", "") + ")" : "(" + type + ")";
    out += (out.empty() ? "" : "\n") + piece;
  }
  if (out.empty() && result.is_object() && result.contains("structuredContent")) out = result["structuredContent"].dump(-1, ' ', false, json::error_handler_t::replace);
  return out;
}

}  // namespace geryon::mcp
