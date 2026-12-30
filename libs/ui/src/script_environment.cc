#include "geryon/ui/script_environment.hh"

#include <QFormLayout>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QVBoxLayout>

#include <utility>

#include "geryon/base/paths.hh"
#include "geryon/script/runtime.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/script_host.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

std::filesystem::path script_environment(const settings::Store& store) {
  const std::string kind = store.get(keys::script_environment);
  if (kind == "managed") return paths::user_data_dir() / "venv";
  if (kind == "venv") {
    const std::string chosen = store.get(keys::script_venv);
    return chosen.empty() ? std::filesystem::path() : paths::expand_user(chosen);
  }
  return {};
}

InstallPackageDialog::InstallPackageDialog(settings::Store& store, ScriptHost& host, QWidget* parent, std::function<void(const QString&)> show_setting)
    : FormDialog(parent, QStringLiteral("install_package"), QSize(640, 420)), store_(store), host_(host), venv_(script_environment(store)) {
  setObjectName(QStringLiteral("InstallPackageDialog"));
  set_title(tr("Install Python packages"));
  set_icon("package");
  std::error_code ec;
  const QString into = QString::fromStdString(venv_.string());
  if (venv_.empty()) {
    set_state(tr("Scripts use the system's packages alone, so there's nowhere to install to"));
  } else if (std::filesystem::exists(venv_ / "pyvenv.cfg", ec)) {
    set_state(tr("Into %1, with its own pip").arg(into));
  } else {
    set_state(tr("Into %1, which is made first").arg(into));
  }
  packages_ = new QLineEdit(this);
  packages_->setObjectName(QStringLiteral("Packages"));
  packages_->setPlaceholderText(tr("capstone networkx==3.3, or a wheel's path"));
  packages_->setEnabled(!venv_.empty());
  form_rows(body())->addRow(tr("Packages"), packages_);
  log_ = new QPlainTextEdit(this);
  log_->setReadOnly(true);
  log_->setFont(code_font(store_));
  log_->setPlaceholderText(tr("What pip says appears here. Nothing is downloaded until you press Install."));
  body()->addWidget(log_, 1);
  if (venv_.empty() && show_setting) {
    connect(add_secondary(tr("Choose an environment…")), &QPushButton::clicked, this, [this, show_setting = std::move(show_setting)] {
      reject();
      show_setting(QString::fromLatin1(keys::script_environment.name));
    });
  }
  // Install leaves the dialog open: its log says how it goes, and another package can follow.
  set_accept(tr("Install"));
  set_accept_check([this] {
    install();
    return false;
  });
  const auto wake = [this] { accept_button()->setEnabled(!venv_.empty() && !packages_->text().trimmed().isEmpty() && !running()); };
  connect(packages_, &QLineEdit::textChanged, this, wake);
  wake();
}

void InstallPackageDialog::set_packages(const QString& text) { packages_->setText(text); }

bool InstallPackageDialog::running() const { return process_ != nullptr; }

QString InstallPackageDialog::log() const { return log_->toPlainText(); }

void InstallPackageDialog::reject() {
  if (!running()) return FormDialog::reject();
  // Stop: pip ends, and the dialog stays with what it said.
  stopped_ = true;
  process_->kill();
}

void InstallPackageDialog::say(const QString& line) { log_->appendPlainText(line); }

void InstallPackageDialog::step(const QString& program, const QStringList& arguments, std::function<void()> then) {
  process_ = new QProcess(this);
  process_->setProcessChannelMode(QProcess::MergedChannels);
  connect(process_, &QProcess::readyRead, this, [this] {
    const QString text = QString::fromUtf8(process_->readAll());
    for (const QString& line : text.split(QLatin1Char('\n'))) {
      if (!line.isEmpty()) say(line);
    }
  });
  connect(process_, &QProcess::finished, this, [this, then = std::move(then)](int code, QProcess::ExitStatus status) {
    process_->deleteLater();
    process_ = nullptr;
    if (status != QProcess::NormalExit || code != 0) {
      finish(false, stopped_ ? tr("Stopped.") : tr("It ended with exit code %1.").arg(code));
      return;
    }
    then();
  });
  connect(process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
    if (error != QProcess::FailedToStart || process_ == nullptr) return;
    process_->deleteLater();
    process_ = nullptr;
    finish(false, tr("It couldn't be started."));
  });
  say(QStringLiteral("$ ") + program + QLatin1Char(' ') + arguments.join(QLatin1Char(' ')));
  process_->start(program, arguments);
}

void InstallPackageDialog::install() {
  const QStringList given = QProcess::splitCommand(packages_->text().trimmed());
  if (given.isEmpty() || venv_.empty() || running()) return;
  stopped_ = false;
  accept_button()->setEnabled(false);
  packages_->setEnabled(false);
  cancel_button()->setText(tr("Stop"));
  const QString venv = QString::fromStdString(venv_.string());
  const auto pip = [this, venv, given] {
    step(venv + QStringLiteral("/bin/python"), QStringList{QStringLiteral("-m"), QStringLiteral("pip"), QStringLiteral("install"), QStringLiteral("--disable-pip-version-check")} + given, [this, venv] {
      // What it installed is importable at once: the environment is taken up, or again.
      connect(&host_, &ScriptHost::environment_used, this, [this](const QString&, const QString& why) {
        finish(why.isEmpty(), why.isEmpty() ? tr("Installed: scripts can import it now.") : why);
      }, Qt::SingleShotConnection);
      host_.use_environment(venv_);
    });
  };
  std::error_code ec;
  if (std::filesystem::exists(venv_ / "pyvenv.cfg", ec)) {
    pip();
  } else {
    // Made with the very Python Geryon embeds, so its packages are of its version.
    step(QString::fromStdString(script::python_executable().string()), {QStringLiteral("-m"), QStringLiteral("venv"), venv}, pip);
  }
}

void InstallPackageDialog::finish(bool ok, const QString& said) {
  say(said);
  packages_->setEnabled(true);
  accept_button()->setEnabled(!packages_->text().trimmed().isEmpty());
  cancel_button()->setText(tr("Close"));
  Q_EMIT ended(ok);
}

}  // namespace geryon::ui
