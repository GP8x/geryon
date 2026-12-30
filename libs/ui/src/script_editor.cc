#include "geryon/ui/script_editor.hh"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <system_error>

#include "geryon/base/paths.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

[[nodiscard]] std::string read_text(const std::filesystem::path& file) {
  std::ifstream in(file);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

}  // namespace

std::filesystem::path bundled_stubs_dir() {
  // Installed: <prefix>/bin/geryon and <prefix>/share/geryon/stubs.
  const std::filesystem::path installed = std::filesystem::path(QCoreApplication::applicationDirPath().toStdString()) / ".." / "share" / "geryon" / "stubs";
  std::error_code ec;
  if (std::filesystem::is_directory(installed / "geryon", ec)) return std::filesystem::weakly_canonical(installed, ec);
#ifdef GERYON_BUILD_STUBS_DIR
  if (std::filesystem::is_directory(std::filesystem::path(GERYON_BUILD_STUBS_DIR) / "geryon", ec)) return GERYON_BUILD_STUBS_DIR;
#endif
  return {};
}

std::filesystem::path user_scripts_dir() { return paths::user_config_dir() / "scripts"; }

Result<std::filesystem::path> ensure_stubs() {
  const std::filesystem::path from = bundled_stubs_dir();
  if (from.empty()) return fail(Errc::NotFound, "this Geryon carries no stubs for editors");
  const std::filesystem::path to = paths::user_data_dir() / "stubs";
  const std::string version = read_text(from / "VERSION");
  std::error_code ec;
  if (std::filesystem::exists(to / "geryon" / "__init__.pyi", ec) && read_text(to / "VERSION") == version) return to;
  // Copied anew: what an older Geryon left goes.
  std::filesystem::remove_all(to / "geryon", ec);
  std::filesystem::create_directories(to / "geryon", ec);
  if (ec) return fail(Errc::Io, "can't make " + to.string() + ": " + ec.message());
  for (const auto& entry : std::filesystem::directory_iterator(from / "geryon", ec)) {
    std::filesystem::copy_file(entry.path(), to / "geryon" / entry.path().filename(), std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) return fail(Errc::Io, "can't copy the stubs to " + to.string() + ": " + ec.message());
  }
  std::filesystem::copy_file(from / "VERSION", to / "VERSION", std::filesystem::copy_options::overwrite_existing, ec);
  if (ec) return fail(Errc::Io, "can't copy the stubs to " + to.string() + ": " + ec.message());
  return to;
}

Result<bool> ensure_editor_config(const std::filesystem::path& stubs) {
  const std::filesystem::path dir = user_scripts_dir();
  const std::filesystem::path config = dir / "pyrightconfig.json";
  std::error_code ec;
  if (std::filesystem::exists(config, ec)) return false;  // the user's own, or ours already: left as it is
  std::filesystem::create_directories(dir, ec);
  if (ec) return fail(Errc::Io, "can't make " + dir.string() + ": " + ec.message());
  QJsonObject settings;
  settings.insert(QStringLiteral("extraPaths"), QJsonArray{QString::fromStdString(stubs.string())});
  settings.insert(QStringLiteral("stubPath"), QString::fromStdString(stubs.string()));
#ifdef GERYON_PYTHON_MAJOR_MINOR
  settings.insert(QStringLiteral("pythonVersion"), QStringLiteral(GERYON_PYTHON_MAJOR_MINOR));
#endif
  std::ofstream out(config);
  out << QJsonDocument(settings).toJson().toStdString();
  if (!out) return fail(Errc::Io, "can't write " + config.string());
  return true;
}

Result<bool> ensure_launch_config(const std::filesystem::path& dir, const std::string& host, std::int64_t port, const QString& name) {
  const std::filesystem::path config = dir / ".vscode" / "launch.json";
  std::error_code ec;
  if (std::filesystem::exists(config, ec)) return false;  // the user's own, or ours already: left as it is
  std::filesystem::create_directories(config.parent_path(), ec);
  if (ec) return fail(Errc::Io, "can't make " + config.parent_path().string() + ": " + ec.message());
  // VS Code's Python Debugger (debugpy) attaching to the one in Geryon.
  QJsonObject connect;
  connect.insert(QStringLiteral("host"), QString::fromStdString(host));
  connect.insert(QStringLiteral("port"), static_cast<qint64>(port));
  QJsonObject attach;
  attach.insert(QStringLiteral("name"), name);
  attach.insert(QStringLiteral("type"), QStringLiteral("debugpy"));
  attach.insert(QStringLiteral("request"), QStringLiteral("attach"));
  attach.insert(QStringLiteral("connect"), connect);
  attach.insert(QStringLiteral("justMyCode"), true);
  QJsonObject launch;
  launch.insert(QStringLiteral("version"), QStringLiteral("0.2.0"));
  launch.insert(QStringLiteral("configurations"), QJsonArray{attach});
  std::ofstream out(config);
  out << QJsonDocument(launch).toJson().toStdString();
  if (!out) return fail(Errc::Io, "can't write " + config.string());
  return true;
}

QString debug_request(const settings::Store& store, const std::filesystem::path& script) {
  const std::string host = store.get(keys::debug_host).empty() ? std::string("127.0.0.1") : store.get(keys::debug_host);
  const std::int64_t port = store.get(keys::debug_port);
  const QString name = QStringLiteral("Attach to Geryon");
  // Where it can't be written (a folder that isn't the user's, as the examples'), there's none.
  if (store.get(keys::debug_launch_json)) (void)ensure_launch_config(script.parent_path(), host, port, name);
  QJsonObject request;
  request.insert(QStringLiteral("host"), QString::fromStdString(host));
  request.insert(QStringLiteral("port"), static_cast<qint64>(port));
  request.insert(QStringLiteral("wait"), store.get(keys::debug_wait));
  request.insert(QStringLiteral("name"), name);
  return QString::fromUtf8(QJsonDocument(request).toJson(QJsonDocument::Compact));
}

namespace {

std::function<bool(const std::filesystem::path&, int)>& builtin_editor() {
  static std::function<bool(const std::filesystem::path&, int)> open;
  return open;
}

}  // namespace

void set_builtin_editor(std::function<bool(const std::filesystem::path& file, int line)> open) { builtin_editor() = std::move(open); }

bool uses_builtin_editor(const settings::Store& store) {
  const QString chosen = QString::fromStdString(store.get(keys::editor_command)).trimmed();
  if (chosen == QLatin1String("builtin")) return true;
  return (chosen.isEmpty() || chosen == QLatin1String("auto")) && QStandardPaths::findExecutable(QStringLiteral("code")).isEmpty();
}

QStringList editor_command(const settings::Store& store, const std::filesystem::path& file, int line) {
  QString chosen = QString::fromStdString(store.get(keys::editor_command)).trimmed();
  if (chosen.isEmpty() || chosen == QLatin1String("auto") || chosen == QLatin1String("builtin")) {
    // An editor outside Geryon: VS Code with the script's folder, whose pyrightconfig.json it
    // reads; else the desktop's opener.
    chosen = !QStandardPaths::findExecutable(QStringLiteral("code")).isEmpty() ? QStringLiteral("code {dir} --goto {file}:{line}") : QStringLiteral("xdg-open {file}");
  }
  QStringList command = QProcess::splitCommand(chosen);
  for (QString& part : command) {
    part.replace(QLatin1String("{file}"), QString::fromStdString(file.string()));
    part.replace(QLatin1String("{dir}"), QString::fromStdString(file.parent_path().string()));
    part.replace(QLatin1String("{line}"), QString::number(std::max(1, line)));
  }
  return command;
}

Result<void> open_in_editor(const settings::Store& store, const std::filesystem::path& file, int line) {
  // A script of the user's own folder: its editor finds the stubs.
  const std::string own = user_scripts_dir().string() + "/";
  if (file.string().starts_with(own)) {
    if (auto stubs = ensure_stubs()) (void)ensure_editor_config(*stubs);
  }
  // The built-in editor, where the setting means it.
  if (uses_builtin_editor(store) && builtin_editor() && builtin_editor()(file, line)) return {};
  const QStringList command = editor_command(store, file, line);
  if (command.isEmpty()) return fail(Errc::InvalidArgument, "scripting.editor.command says no command");
  if (!QProcess::startDetached(command.front(), command.mid(1))) {
    return fail(Errc::Io, "the editor couldn't be started: " + command.join(QLatin1Char(' ')).toStdString() + " (scripting.editor.command)");
  }
  return {};
}

Result<std::filesystem::path> new_script(const std::string& name, bool declared) {
  static const QRegularExpression identifier(QStringLiteral("^[A-Za-z_][A-Za-z0-9_]*$"));
  if (!identifier.match(QString::fromStdString(name)).hasMatch() || name.starts_with('_')) {
    return fail(Errc::InvalidArgument, "a script's name is a Python name, not starting with _: annotate_syscalls");
  }
  const std::filesystem::path dir = user_scripts_dir();
  const std::filesystem::path file = dir / (name + ".py");
  std::error_code ec;
  if (std::filesystem::exists(file, ec)) return fail(Errc::InvalidArgument, file.string() + " is there already");
  std::filesystem::create_directories(dir, ec);
  std::string title = name;
  std::ranges::replace(title, '_', ' ');
  title[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(title[0])));
  std::ofstream out(file);
  if (declared) {
    out << "\"\"\"" << title << ".\"\"\"\n"
        << "import geryon as gy\n\n\n"
        << "@gy.script(category=\"Mine\")\n"
        << "def " << name << "(p: gy.Program, count: int = 10):\n"
        << "    \"\"\"What it does: the Scripts panel and its dialog show this.\"\"\"\n"
        << "    for fn in list(p.functions)[:count]:\n"
        << "        print(fn.address, fn.name)\n";
  } else {
    out << "\"\"\"" << title << ".\n\nWhat it does: the Scripts panel shows this.\n\"\"\"\n"
        << "import geryon as gy\n\n"
        << "p = gy.program\n"
        << "print(p.name, len(p.functions), \"functions\")\n";
  }
  if (!out) return fail(Errc::Io, "can't write " + file.string());
  return file;
}

QString edit_link(const QString& path, int line) { return QStringLiteral("edit:%1:%2").arg(line).arg(path); }

std::optional<std::pair<std::filesystem::path, int>> edit_target(const QString& link) {
  if (!link.startsWith(QLatin1String("edit:"))) return std::nullopt;
  const qsizetype colon = link.indexOf(QLatin1Char(':'), 5);
  if (colon < 0) return std::nullopt;
  bool ok = false;
  const int line = link.mid(5, colon - 5).toInt(&ok);
  if (!ok) return std::nullopt;
  return std::pair{std::filesystem::path(link.mid(colon + 1).toStdString()), line};
}

}  // namespace geryon::ui
