#pragma once

#include <QJsonObject>
#include <QString>

#include <functional>
#include <map>
#include <optional>
#include <utility>

#include "geryon/ui/form_dialog.hh"

class QFormLayout;
class QLineEdit;

namespace geryon::ui {

/// A @gy.script function's parameters as a dialog: a field for each, of its kind, with
/// its default, from what the script says of itself read without running it. The program is
/// the one in front; a Function or an Address left empty is where the cursor is.
class ScriptParametersDialog : public FormDialog {
  Q_OBJECT

 public:
  /// `described` is the script's description as JSON (`asked_by` names the script while it's a
  /// form one that's running asks for); `last` its values the last time it ran.
  ScriptParametersDialog(const QJsonObject& described, const QJsonObject& last = {}, QWidget* parent = nullptr);
  /// The values given, by name, as JSON: what is left empty isn't there, and has its default.
  [[nodiscard]] QJsonObject values() const;
  /// Sets a parameter's field, as if typed (a bool's by "true" or "false").
  void set_value(const QString& name, const QString& text);
  /// Whether every parameter that has to be given is.
  [[nodiscard]] bool complete() const;

 private:
  void check();
  /// What's wrong with a parameter as it's filled in; empty for nothing.
  [[nodiscard]] QString problem(const QString& name) const;
  std::map<QString, std::pair<QLineEdit*, QString>> edits_;  ///< the typed ones, by name: the field and its kind
  QFormLayout* form_ = nullptr;
  std::map<QString, std::function<std::optional<QJsonValue>()>> read_;  ///< by name: nothing for left empty
  std::map<QString, std::function<void(const QString&)>> write_;
  std::map<QString, bool> required_;
};

}  // namespace geryon::ui
