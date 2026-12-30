#include "geryon/ai/external_tools.hh"

#include <algorithm>
#include <chrono>
#include <format>

#include "geryon/base/hash.hh"
#include "geryon/base/json_field.hh"
#include "geryon/base/log.hh"

namespace geryon::ai {

namespace {

using json = nlohmann::json;

std::string endpoint_of(const mcp::ServerConfig& c) { return !c.url.empty() ? c.url : c.command.empty() ? std::string() : c.command.front(); }

}  // namespace

std::string ExternalTools::exposed(const std::string& server, const std::string& tool) {
  std::string name = server + "__" + tool;
  for (char& c : name) {
    if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '-') c = '_';
  }
  // 64 at most, as OpenAI-style APIs take: a long one cut, with a hash of the whole to keep it apart.
  if (name.size() > 64) name = name.substr(0, 55) + "_" + sha256_hex(server + "\n" + tool).substr(0, 8);
  return name;
}

ExternalTools::ExternalTools(Options options) : options_(std::move(options)) {
  for (const mcp::ServerConfig& c : options_.servers.servers) {
    if (c.enabled) servers_.push_back({c, nullptr, {}, json::array()});
  }
}

ExternalTools::~ExternalTools() = default;

bool ExternalTools::any() const {
  std::lock_guard lock(mutex_);
  return !servers_.empty();
}

std::vector<std::string> ExternalTools::connect() {
  std::lock_guard lock(mutex_);
  std::vector<std::string> problems;
  for (std::size_t i = 0; i < servers_.size(); ++i) {
    Server& s = servers_[i];
    if (s.client == nullptr && s.problem.empty()) {
      auto client = mcp::Client::connect(s.config, options_.secret, {.self = options_.self});
      if (!client) {
        s.problem = client.error().message;
      } else {
        auto listed = (*client)->list_tools();
        if (!listed) {
          s.problem = listed.error().message;
        } else {
          s.client = std::move(*client);
          s.tools = std::move(*listed);
          for (const json& t : s.tools) {
            const std::string tool = json_field(t, "name", "");
            offered_[exposed(s.config.name, tool)] = {i, tool, json_field(json_object(t, "annotations"), "readOnlyHint", false), json_field(t, "description", "")};
          }
        }
      }
      if (!s.problem.empty()) log_warn("mcp", "an MCP server isn't used: {}", s.problem);
    }
    if (!s.problem.empty()) problems.push_back(s.problem);
  }
  connected_ = true;
  return problems;
}

json ExternalTools::tools() {
  bool connected = false;
  {
    std::lock_guard lock(mutex_);
    connected = connected_;
  }
  if (!connected) (void)connect();
  std::lock_guard lock(mutex_);
  json out = json::array();
  for (const auto& [name, o] : offered_) {
    const Server& s = servers_[o.server];
    json schema = json::object();
    for (const json& t : s.tools) {
      if (json_field(t, "name", "") == o.tool) schema = json_object(t, "inputSchema");
    }
    if (!schema.is_object()) schema = json::object();
    if (!schema.contains("type")) schema["type"] = "object";
    out.push_back({{"name", name},
                   {"description", "(" + s.config.name + ", an external MCP server) " + o.description},
                   {"parameters", std::move(schema)},
                   {"writes", !o.read_only},
                   {"external", true},
                   {"server", s.config.name}});
  }
  return out;
}

bool ExternalTools::same_servers(const mcp::ServersFile& file) const {
  std::lock_guard lock(mutex_);
  std::vector<const mcp::ServerConfig*> enabled;
  for (const mcp::ServerConfig& c : file.servers) {
    if (c.enabled) enabled.push_back(&c);
  }
  if (enabled.size() != servers_.size()) return false;
  for (std::size_t i = 0; i < enabled.size(); ++i) {
    const mcp::ServerConfig& a = *enabled[i];
    const mcp::ServerConfig& b = servers_[i].config;
    if (a.name != b.name || a.command != b.command || a.env != b.env || a.cwd != b.cwd || a.url != b.url || a.headers != b.headers || a.bearer != b.bearer || a.timeout != b.timeout) {
      return false;
    }
  }
  return true;
}

void ExternalTools::take_always(const mcp::ServersFile& file) {
  std::lock_guard lock(mutex_);
  for (Server& s : servers_) {
    for (const mcp::ServerConfig& c : file.servers) {
      if (c.name == s.config.name) s.config.always = c.always;
    }
  }
}

bool ExternalTools::owns(const std::string& name) const {
  std::lock_guard lock(mutex_);
  return offered_.contains(name);
}

void ExternalTools::remember_always(const std::string& server, const std::string& tool) {
  for (Server& s : servers_) {
    if (s.config.name == server) s.config.always.insert(tool);
  }
  if (options_.file.empty()) return;
  // Kept in mcp.toml, as it is now: another may have changed it meanwhile.
  auto file = mcp::load_servers(options_.file);
  if (!file) return log_warn("mcp", "\"always\" for {} isn't kept: {}", tool, file.error().message);
  for (mcp::ServerConfig& c : file->servers) {
    if (c.name == server) c.always.insert(tool);
  }
  if (auto saved = mcp::save_servers(*file, options_.file); !saved) log_warn("mcp", "\"always\" for {} isn't kept: {}", tool, saved.error().message);
}

json ExternalTools::call(const std::string& name, const json& arguments, const std::function<bool()>& canceled) {
  Offered o;
  mcp::Client* client = nullptr;
  mcp::ServerConfig config;
  {
    std::lock_guard lock(mutex_);
    const auto it = offered_.find(name);
    if (it == offered_.end()) return {{"error", "there's no tool " + name}};
    o = it->second;
    client = servers_[o.server].client.get();
    config = servers_[o.server].config;
  }
  AuditEntry entry;
  entry.kind = "mcp_tool";
  entry.client = options_.client;
  entry.profile = config.name;
  entry.endpoint = endpoint_of(config);
  entry.model = o.tool;
  entry.request = arguments;
  // Asked first, unless read-only or let always.
  if (!o.read_only && !config.always.contains(o.tool)) {
    const Answer answer = options_.approve ? options_.approve({config.name, o.tool, o.description, arguments}, canceled) : Answer::Deny;
    if (answer == Answer::Deny) {
      entry.error = "denied";
      if (options_.audit) (void)options_.audit->add(entry);
      return {{"error", "the user didn't let " + o.tool + " of " + config.name + " run"}};
    }
    if (answer == Answer::Always) {
      std::lock_guard lock(mutex_);
      remember_always(config.name, o.tool);
    }
  }
  const auto started = std::chrono::steady_clock::now();
  auto r = client->call_tool(o.tool, arguments, canceled);
  entry.ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count();
  if (!r) {
    entry.error = r.error().message;
    if (options_.audit) (void)options_.audit->add(entry);
    return {{"error", r.error().message}};
  }
  entry.response = *r;
  if (json_field(*r, "isError", false)) entry.error = mcp::result_text(*r);
  if (options_.audit) (void)options_.audit->add(entry);
  if (json_field(*r, "isError", false)) return {{"error", mcp::result_text(*r)}};
  if (r->contains("structuredContent")) return {{"result", (*r)["structuredContent"]}};
  return {{"result", mcp::result_text(*r)}};
}

CombinedToolHost::CombinedToolHost(std::shared_ptr<ToolHost> inner, std::shared_ptr<ExternalTools> external) : inner_(std::move(inner)), external_(std::move(external)) {}

Result<json> CombinedToolHost::tools() {
  auto own = inner_->tools();
  if (!own) return own;
  for (json& t : external_->tools()) own->push_back(std::move(t));
  return own;
}

Result<void> CombinedToolHost::begin(const std::string& session, const std::string& label, bool writes) { return inner_->begin(session, label, writes); }

Result<json> CombinedToolHost::call(const std::string& session, const std::string& name, const json& arguments) {
  if (!external_->owns(name)) return inner_->call(session, name, arguments);
  interrupted_ = false;
  return external_->call(name, arguments, [this] { return stopped_.load() || interrupted_.load(); });
}

Result<std::string> CombinedToolHost::end(const std::string& session) { return inner_->end(session); }

void CombinedToolHost::cancel() {
  stopped_ = true;
  inner_->cancel();
}

void CombinedToolHost::interrupt() {
  interrupted_ = true;
  inner_->interrupt();
}

}  // namespace geryon::ai
