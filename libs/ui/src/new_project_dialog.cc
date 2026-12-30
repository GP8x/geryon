#include "geryon/ui/new_project_dialog.hh"

#include <QFormLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include <utility>

#include "geryon/project/naming.hh"
#include "geryon/project/project.hh"
#include "geryon/ui/messages.hh"

namespace geryon::ui {

namespace {

/// A plain cause ("The disk is full.") as the end of a sentence ("… here: the disk is full."),
/// names that start it ("Ghidra has it open") kept as they are.
QString as_clause(QString why) {
  if (why.size() > 1 && why[0].isUpper() && why[1].isLower() && !why.startsWith(QLatin1String("Ghidra")) && !why.startsWith(QLatin1String("Geryon"))) {
    why[0] = why[0].toLower();
  }
  return why;
}

}  // namespace

NewProjectDialog::NewProjectDialog(const std::filesystem::path& location, QWidget* parent) : FormDialog(parent, QStringLiteral("new_project"), QSize(520, 0)) {
  set_title(tr("New project"));
  set_icon("folder-plus");
  name_ = new QLineEdit(this);
  name_->setObjectName(QStringLiteral("NewProjectName"));
  location_ = new QLineEdit(QString::fromStdString(location.string()), this);
  location_->setObjectName(QStringLiteral("NewProjectLocation"));
  QFormLayout* rows = form_rows(body());
  rows->addRow(tr("Name"), name_);
  rows->addRow(tr("Location"), path_control(location_, PathKind::Folder));
  set_accept(tr("Create"));
  set_accept_check([this] { return create(); });
  connect(name_, &QLineEdit::textChanged, this, &NewProjectDialog::validate);
  connect(location_, &QLineEdit::textChanged, this, &NewProjectDialog::validate);
  validate();
}

std::filesystem::path NewProjectDialog::location() const { return location_->text().toStdString(); }
std::string NewProjectDialog::name() const { return name_->text().trimmed().toStdString(); }

QString NewProjectDialog::problem() const {
  const QString named = field_problem(name_);
  return !named.isEmpty() ? named : field_problem(location_);
}

void NewProjectDialog::validate() {
  QString named, placed;
  std::error_code ec;
  const project::Locator there{location(), name()};
  if (name().empty()) {
    // Nothing to say: the field is empty, and Create waits.
  } else if (auto r = project::check_name(name(), "Project name"); !r) {
    named = QString::fromStdString(r.error().message);
  } else if (there.exists() || std::filesystem::exists(there.rep(), ec)) {
    named = tr("There's a project with that name there");
  }
  if (!std::filesystem::is_directory(location(), ec)) {
    placed = location().empty() ? QString() : tr("There's no such folder");
  } else if (auto l = project::check_project_location(location()); !l) {
    placed = QString::fromStdString(l.error().message);
  }
  set_field_problem(name_, named);
  set_field_problem(location_, placed);
  // A failure said before goes with the edit that may have mended it.
  delete std::exchange(details_, nullptr);
  accept_button()->setEnabled(!name().empty() && !location().empty() && named.isEmpty() && placed.isEmpty());
}

bool NewProjectDialog::create() {
  if (!create_) return true;
  const auto made = create_(location(), name());
  if (made) return true;
  // The name and the folder were checked as they were typed: what's left is the disk. Said
  // here, with what was typed kept, so another folder is one edit away; Create tries again.
  const QString raw = QString::fromStdString(made.error().message);
  QString why = plain_cause(made.error());
  if (why.isEmpty()) why = unwritable_cause(QString::fromStdString((location() / (name() + ".gpr")).string()));
  if (why.endsWith(QLatin1Char('.'))) why.chop(1);
  set_field_problem(location_, tr("Couldn't make the project here: %1").arg(why.isEmpty() ? raw : as_clause(why)));
  delete std::exchange(details_, nullptr);
  if (!why.isEmpty()) {
    details_ = details_fold({}, raw, false, this);
    body()->addWidget(details_);
  }
  return false;
}

}  // namespace geryon::ui
