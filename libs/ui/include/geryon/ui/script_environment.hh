#pragma once

#include <QString>

#include <filesystem>
#include <functional>

#include "geryon/settings/store.hh"
#include "geryon/ui/form_dialog.hh"

class QLineEdit;
class QPlainTextEdit;
class QProcess;

namespace geryon::ui {

class ScriptHost;

/// The script environment the settings name: the managed venv in Geryon's data
/// directory, the one chosen (scripting.venv), or none. It needn't exist yet.
[[nodiscard]] std::filesystem::path script_environment(const settings::Store& store);

/// Install Python Package: installs packages into the script environment with its
/// own pip, only when asked, making the managed environment first if there is none, and makes
/// what it installed importable at once. Its log is pip's.
class InstallPackageDialog : public FormDialog {
  Q_OBJECT

 public:
  /// `show_setting` opens Settings at a setting, by its key: where the environment is chosen,
  /// offered while there's none.
  InstallPackageDialog(settings::Store& store, ScriptHost& host, QWidget* parent = nullptr, std::function<void(const QString&)> show_setting = {});

  /// What pip is given: package names or files, and its options, as on a command line.
  void set_packages(const QString& text);
  /// Starts installing what's given.
  void install();
  [[nodiscard]] bool running() const;
  [[nodiscard]] QString log() const;
  /// Stops what's running and stays open; else closes.
  void reject() override;

 Q_SIGNALS:
  /// It ended: everything was installed and is importable, or not.
  void ended(bool ok);

 private:
  void step(const QString& program, const QStringList& arguments, std::function<void()> then);
  void finish(bool ok, const QString& said);
  void say(const QString& line);

  settings::Store& store_;
  ScriptHost& host_;
  std::filesystem::path venv_;
  QLineEdit* packages_ = nullptr;
  QPlainTextEdit* log_ = nullptr;
  QProcess* process_ = nullptr;
  bool stopped_ = false;  ///< by Stop, not by itself
};

}  // namespace geryon::ui
