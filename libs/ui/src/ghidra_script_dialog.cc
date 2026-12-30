#include "geryon/ui/ghidra_script_dialog.hh"

#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QProcess>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

#include "geryon/ui/components.hh"

namespace geryon::ui {

GhidraScriptDialog::GhidraScriptDialog(const fallback::GhidraScript& script, const QString& program, QWidget* parent)
    : FormDialog(parent, QStringLiteral("ghidra_script"), QSize(560, 480)) {
  set_title(tr("Run %1 with Ghidra").arg(QString::fromStdString(script.name)));
  set_state(tr("%1 on %2, by headless Ghidra").arg(QString::fromStdString(script.file.filename().string()), program));
  set_icon("file-code");
  const auto words = [this](const QString& text) {
    auto* label = new QLabel(text, this);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    body()->addWidget(label);
  };
  if (!script.description.empty()) words(QString::fromStdString(script.description));
  words(tr("The program is saved first, the project is Ghidra's while it runs, and the program opens again at Ghidra's new version. "
           "Revert Ghidra Script Run brings back the version from before."));
  args_ = new QLineEdit(this);
  args_->setPlaceholderText(tr("what getScriptArgs() gives, as a shell would split it"));
  form_rows(body())->addRow(tr("Arguments"), args_);

  body()->addWidget(form_heading(tr("Answers"), this));
  words(tr("For its ask…() calls (<Script>.properties), read after its arguments: a key is the ask's title and message joined by a space. "
           "The keys its text shows are filled in; one left empty goes unanswered."));
  properties_ = new QTableWidget(0, 2, this);
  properties_->setHorizontalHeaderLabels({tr("Key"), tr("Value")});
  properties_->horizontalHeader()->setStretchLastSection(true);
  properties_->verticalHeader()->hide();
  body()->addWidget(properties_, 1);
  for (const std::string& key : fallback::ghidra_script_asks(script.file)) add_property(QString::fromStdString(key), {});

  keep_ = new Switch(this);
  keep_->setCheckable(true);
  keep_->setChecked(true);
  body()->addWidget(option_row(tr("Keep what it changes"), tr("Off, it runs read-only (-readOnly): for a script that only reports"), keep_, this));

  connect(add_secondary(tr("Add answer"), false, "plus"), &QPushButton::clicked, this, [this] {
    add_property({}, {});
    properties_->setFocus();
    properties_->editItem(properties_->item(properties_->rowCount() - 1, 0));
  });
  set_accept(tr("Run"));
}

std::vector<std::string> GhidraScriptDialog::args() const {
  std::vector<std::string> out;
  for (const QString& part : QProcess::splitCommand(args_->text())) out.push_back(part.toStdString());
  return out;
}

std::vector<std::pair<std::string, std::string>> GhidraScriptDialog::properties() const {
  std::vector<std::pair<std::string, std::string>> out;
  for (int r = 0; r < properties_->rowCount(); ++r) {
    const QTableWidgetItem* key = properties_->item(r, 0);
    const QTableWidgetItem* value = properties_->item(r, 1);
    // An empty value is as good as none to GhidraScript.loadAskValue.
    if (key == nullptr || key->text().trimmed().isEmpty() || value == nullptr || value->text().trimmed().isEmpty()) continue;
    out.emplace_back(key->text().trimmed().toStdString(), value->text().toStdString());
  }
  return out;
}

bool GhidraScriptDialog::keep_changes() const { return keep_->isChecked(); }

void GhidraScriptDialog::set_args(const QString& text) { args_->setText(text); }

void GhidraScriptDialog::add_property(const QString& key, const QString& value) {
  const int r = properties_->rowCount();
  properties_->insertRow(r);
  properties_->setItem(r, 0, new QTableWidgetItem(key));
  properties_->setItem(r, 1, new QTableWidgetItem(value));
}

void GhidraScriptDialog::set_keep_changes(bool keep) { keep_->setChecked(keep); }

}  // namespace geryon::ui
