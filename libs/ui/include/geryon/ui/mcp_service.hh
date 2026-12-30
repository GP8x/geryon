#pragma once

#include <QObject>
#include <QString>

#include <memory>
#include <string>
#include <vector>

#include "geryon/ai/mcp_tools.hh"
#include "geryon/base/error.hh"
#include "geryon/settings/store.hh"

namespace geryon::mcp {
class HttpServer;
class Server;
class UnixServer;
}  // namespace geryon::mcp

namespace geryon::ui {

class AiHost;
class Workspace;

/// The window's MCP server, while a project is open and the master switch and
/// ai.mcp.server.enabled allow: on a Unix socket of the user's own, which `geryon-cli mcp` relays an
/// agent to (ai.mcp.server.socket), and over HTTP on the loopback with a bearer token
/// (ai.mcp.server.http). Its tools are the registry's on the programs open, a call naming one or on
/// the one in front; a client's drafts go to the Review panel when submitted, when its session
/// ends, when idle (ai.mcp.server.draft_idle), or when the user takes them.
class McpService : public QObject {
  Q_OBJECT

 public:
  McpService(Workspace& workspace, AiHost& host);
  ~McpService() override;

  /// Starts or stops it as the project, the switches and the settings say now.
  void update();
  [[nodiscard]] bool running() const { return server_ != nullptr; }
  [[nodiscard]] QString socket_path() const;
  [[nodiscard]] QString http_url() const;
  [[nodiscard]] const QString& token() const { return token_; }
  [[nodiscard]] int connections() const;
  /// Why it isn't running as asked, if it isn't.
  [[nodiscard]] const QString& error() const { return error_; }
  [[nodiscard]] std::vector<ai::McpTools::Draft> drafts() const;
  /// Sends a client's draft to review now, before it's done with it: the Review panel's Take Now.
  void take_draft(const std::string& id);
  void take_all_drafts();

 Q_SIGNALS:
  /// Started, stopped, or its drafts changed.
  void changed();

 private:
  struct Shared;
  void start();
  void stop();
  /// What the transports' threads read of the window, kept up to date on its thread.
  void refresh();

  Workspace& workspace_;
  AiHost& host_;
  std::shared_ptr<Shared> shared_;
  std::shared_ptr<ai::McpTools> tools_;
  std::unique_ptr<mcp::Server> server_;
  std::unique_ptr<mcp::UnixServer> socket_;
  std::unique_ptr<mcp::HttpServer> http_;
  QString token_, error_;
  settings::Store::Subscription subscription_;
};

}  // namespace geryon::ui
