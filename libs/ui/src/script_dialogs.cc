#include "geryon/ui/script_dialogs.hh"

#include <algorithm>
#include <QCheckBox>
#include <QComboBox>
#include <QDoubleValidator>
#include <QFormLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRegularExpressionValidator>
#include <QVBoxLayout>

namespace geryon::ui {

namespace {

/// An integer as Python reads one: any base, with its prefix.
[[nodiscard]] std::optional<qlonglong> integer(const QString& text) {
  const QString t = text.trimmed();
  bool ok = false;
  qlonglong value = 0;
  if (t.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)) value = t.mid(2).toLongLong(&ok, 16);
  else if (t.startsWith(QLatin1String("-0x"), Qt::CaseInsensitive)) value = -t.mid(3).toLongLong(&ok, 16);
  else if (t.startsWith(QLatin1String("0o"), Qt::CaseInsensitive)) value = t.mid(2).toLongLong(&ok, 8);
  else if (t.startsWith(QLatin1String("0b"), Qt::CaseInsensitive)) value = t.mid(2).toLongLong(&ok, 2);
  else value = t.toLongLong(&ok, 10);
  return ok ? std::optional(value) : std::nullopt;
}

[[nodiscard]] QString shown(const QJsonValue& value) {
  if (value.isBool()) return value.toBool() ? QStringLiteral("true") : QStringLiteral("false");
  if (value.isDouble()) {
    const double d = value.toDouble();
    return d == static_cast<double>(static_cast<qlonglong>(d)) ? QString::number(static_cast<qlonglong>(d)) : QString::number(d);
  }
  return value.toString();
}

/// A parameter's name as a label: `max_size` is "Max size".
[[nodiscard]] QString label_of(const QString& name) {
  QString words = name;
  words.replace(QLatin1Char('_'), QLatin1Char(' '));
  if (!words.isEmpty()) words[0] = words[0].toUpper();
  return words;
}

/// A description this short is the line under the title.
constexpr int kStateChars = 70;

}  // namespace

ScriptParametersDialog::ScriptParametersDialog(const QJsonObject& described, const QJsonObject& last, QWidget* parent)
    : FormDialog(parent, QStringLiteral("script_parameters"), QSize(520, 0)) {
  setObjectName(QStringLiteral("ScriptParametersDialog"));
  set_title(described.value(QStringLiteral("title")).toString());
  set_icon("file-code");
  // Who asks, else what the script does: under the title while it's a line, else over the fields.
  const QString about = described.value(QStringLiteral("description")).toString().trimmed();
  const QString asker = described.value(QStringLiteral("asked_by")).toString();
  const bool line = !about.contains(QLatin1Char('\n')) && about.size() <= kStateChars;
  set_state(!asker.isEmpty() ? tr("Asked by %1").arg(asker) : line ? about : QString());
  if (!about.isEmpty() && (!line || !asker.isEmpty())) {
    auto* label = new QLabel(about, this);
    label->setWordWrap(true);
    label->setTextFormat(Qt::PlainText);
    body()->addWidget(label);
  }
  form_ = form_rows(body());
  for (const QJsonValue& value : described.value(QStringLiteral("params")).toArray()) {
    const QJsonObject param = value.toObject();
    const QString name = param.value(QStringLiteral("name")).toString();
    const QString kind = param.value(QStringLiteral("kind")).toString();
    if (kind == QLatin1String("program")) continue;  // the one in front
    const bool required = param.value(QStringLiteral("required")).toBool();
    required_[name] = required;
    const QJsonValue start = last.contains(name) ? last.value(name) : param.value(QStringLiteral("default"));
    const QString label = label_of(name);
    if (kind == QLatin1String("bool")) {
      auto* box = new QCheckBox(this);
      box->setObjectName(name);
      box->setChecked(start.toBool());
      form_->addRow(label, box);
      read_[name] = [box]() -> std::optional<QJsonValue> { return QJsonValue(box->isChecked()); };
      write_[name] = [box](const QString& text) { box->setChecked(text == QLatin1String("true")); };
      continue;
    }
    if (kind == QLatin1String("choice")) {
      auto* box = new QComboBox(this);
      box->setObjectName(name);
      const QJsonArray choices = param.value(QStringLiteral("choices")).toArray();
      for (const QJsonValue& choice : choices) box->addItem(shown(choice));
      if (!start.isNull() && !start.isUndefined()) box->setCurrentText(shown(start));
      form_->addRow(label, box);
      read_[name] = [box, choices]() -> std::optional<QJsonValue> {
        const int i = box->currentIndex();
        return i >= 0 ? std::optional(choices[i]) : std::nullopt;
      };
      write_[name] = [box](const QString& text) { box->setCurrentText(text); };
      continue;
    }
    auto* edit = new QLineEdit(this);
    edit->setObjectName(name);
    if (!start.isNull() && !start.isUndefined()) edit->setText(shown(start));
    if (kind == QLatin1String("function") || kind == QLatin1String("address")) edit->setPlaceholderText(tr("where the cursor is"));
    else edit->setPlaceholderText(required ? tr("required") : tr("its default"));
    form_->addRow(label, kind == QLatin1String("path") ? path_control(edit, PathKind::Open) : edit);
    read_[name] = [edit, kind]() -> std::optional<QJsonValue> {
      const QString text = edit->text().trimmed();
      if (text.isEmpty()) return std::nullopt;
      if (kind == QLatin1String("int")) {
        const auto value = integer(text);
        return value ? std::optional(QJsonValue(static_cast<double>(*value))) : std::nullopt;
      }
      if (kind == QLatin1String("float")) {
        bool ok = false;
        const double value = text.toDouble(&ok);
        return ok ? std::optional(QJsonValue(value)) : std::nullopt;
      }
      return QJsonValue(edit->text());
    };
    write_[name] = [edit](const QString& text) { edit->setText(text); };
    edits_[name] = {edit, kind};
    connect(edit, &QLineEdit::textChanged, this, &ScriptParametersDialog::check);
  }
  if (form_->rowCount() == 0) {
    body()->addWidget(new QLabel(tr("It takes the program in front, and nothing more."), this));
  }
  set_accept(tr("Run"));
  set_accept_check([this] { return complete(); });
  check();
}

QJsonObject ScriptParametersDialog::values() const {
  QJsonObject out;
  for (const auto& [name, read] : read_) {
    if (const auto value = read()) out.insert(name, *value);
  }
  return out;
}

void ScriptParametersDialog::set_value(const QString& name, const QString& text) {
  if (const auto it = write_.find(name); it != write_.end()) it->second(text);
  check();
}

QString ScriptParametersDialog::problem(const QString& name) const {
  const auto field = edits_.find(name);
  const bool empty = field != edits_.end() && field->second.first->text().trimmed().isEmpty();
  if (!read_.at(name)()) {
    if (field != edits_.end() && !empty) {
      return field->second.second == QLatin1String("int") ? tr("%1 must be a whole number, such as 32 or 0x20").arg(label_of(name))
                                                          : tr("%1 must be a number, such as 0.5").arg(label_of(name));
    }
    if (const auto it = required_.find(name); it != required_.end() && it->second) return tr("Fill in %1").arg(label_of(name));
  }
  return {};
}

bool ScriptParametersDialog::complete() const {
  return std::ranges::all_of(read_, [this](const auto& entry) { return problem(entry.first).isEmpty(); });
}

void ScriptParametersDialog::check() {
  if (accept_button() == nullptr) return;  // still being made
  // A wrong value is said under its field; one only not filled in yet isn't wrong, and the foot
  // says that it's waited for.
  QString waits;
  for (const auto& [name, field] : edits_) {
    const QString why = problem(name);
    const bool typed = !field.first->text().trimmed().isEmpty();
    set_field_problem(field.first, typed ? why : QString());
    if (waits.isEmpty() && !typed) waits = why;
  }
  set_waiting(waits);
  accept_button()->setEnabled(complete());
}

}  // namespace geryon::ui
