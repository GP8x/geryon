#include "setup_dialog.hh"

#include <QAction>
#include <QFileDialog>
#include <QHeaderView>
#include <QLabel>
#include <QPushButton>
#include <QStyledItemDelegate>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <map>

#include "geryon/app/doctor.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/looks.hh"
#include "geryon/ui/messages.hh"

namespace geryon::gui {

using Status = app::DoctorCheck::Status;

namespace {

/// A check in words, by the name the command line has it under; a name that isn't here (a setting's)
/// as it is.
QString in_words(const std::string& name) {
  static const std::map<std::string, const char*, std::less<>> words = {
      {"skipped", QT_TR_NOOP("Passed over")},
      {"install", QT_TR_NOOP("Installation")},
      {"profile", QT_TR_NOOP("Compatibility profile")},
      {"revision", QT_TR_NOOP("Revision")},
      {"decompile", QT_TR_NOOP("Decompiler")},
      {"sleigh", QT_TR_NOOP("Language compiler")},
      {"demangler_gnu_v2_41", QT_TR_NOOP("GNU demangler 2.41")},
      {"demangler_gnu_v2_24", QT_TR_NOOP("GNU demangler 2.24")},
      {"lzfse", QT_TR_NOOP("LZFSE reader")},
      {"languages", QT_TR_NOOP("Languages")},
      {"sla files", QT_TR_NOOP("Compiled languages")},
      {"sla format", QT_TR_NOOP("Compiled languages' format")},
      {"deprecated", QT_TR_NOOP("Deprecated languages")},
      {"java", QT_TR_NOOP("Java")},
      {"python3", QT_TR_NOOP("Python")},
      {"venv", QT_TR_NOOP("Python environments")},
      {"seccomp", QT_TR_NOOP("System call filter")},
      {"landlock", QT_TR_NOOP("Landlock")},
      {"user namespaces", QT_TR_NOOP("User namespaces")},
      {"no_new_privs", QT_TR_NOOP("No new privileges")},
      {"system", QT_TR_NOOP("For everyone")},
      {"user", QT_TR_NOOP("Yours")},
      {"file", QT_TR_NOOP("File")},
  };
  const auto it = words.find(name);
  return it != words.end() ? SetupDialog::tr(it->second) : QString::fromStdString(name);
}

/// What was found: a path in the code font, cut in its middle where it's too long, as its end is
/// what tells it from the others.
class Found final : public QStyledItemDelegate {
 public:
  using QStyledItemDelegate::QStyledItemDelegate;

 protected:
  void initStyleOption(QStyleOptionViewItem* option, const QModelIndex& index) const override {
    QStyledItemDelegate::initStyleOption(option, index);
    if (!option->text.startsWith(QLatin1Char('/'))) return;
    option->font = ui::code_face(option->font);
    option->fontMetrics = QFontMetrics(option->font);
    option->textElideMode = Qt::ElideMiddle;
  }
};

/// The raw message behind a strip's Details: in a card over `parent`, open and copyable.
void show_details(QWidget* parent, const QString& title, const QString& details) {
  ui::Ask a;
  a.kind = ui::AskKind::Error;
  a.title = title;
  a.details = details;
  a.details_open = true;
  a.cancel = QObject::tr("Close");
  a.width = ui::AskWidth::Medium;
  (void)ui::ask(parent, a);
}

}  // namespace

SetupDialog::SetupDialog(settings::Store& store, settings::StandardDirs dirs, QWidget* parent)
    : FormDialog(parent, QStringLiteral("setup"), QSize(760, 520)), store_(store), dirs_(std::move(dirs)) {
  set_title(tr("Check setup"));
  set_icon("list-checks");
  missing_ = new QLabel(tr("Geryon uses an installed Ghidra (12.2 or newer) for its processor specs, its decompiler and its data type archives. "
                           "None was found: choose its folder."),
                        this);
  missing_->setWordWrap(true);
  body()->addWidget(missing_);
  checks_ = new QTreeWidget(this);
  checks_->setHeaderLabels({tr("Check"), tr("Result")});
  checks_->setRootIsDecorated(true);
  checks_->setItemDelegateForColumn(1, new Found(checks_));
  checks_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  body()->addWidget(checks_, 1);
  choose_ = add_secondary(tr("Choose Ghidra folder…"), false, "folder-open");
  connect(choose_, &QPushButton::clicked, this, &SetupDialog::choose_install);
  connect(add_secondary(tr("Check again"), false, "refresh-cw"), &QPushButton::clicked, this, &SetupDialog::run_checks);
  run_checks();
}

void SetupDialog::run_checks() {
  checks_->clear();
  const auto checks = app::run_doctor_checks(store_, dirs_, {});
  QTreeWidgetItem* section = nullptr;
  int failed = 0;
  for (const auto& c : checks) {
    if (section == nullptr || section->text(0) != QString::fromStdString(c.section)) {
      section = new QTreeWidgetItem(checks_, {QString::fromStdString(c.section)});
      section->setExpanded(true);
    }
    auto* item = new QTreeWidgetItem(section, {in_words(c.name), QString::fromStdString(c.detail)});
    item->setToolTip(1, QString::fromStdString(c.detail));
    item->setIcon(0, c.status == Status::Fail   ? ui::icon("circle-x", "ui.error")
                     : c.status == Status::Warn ? ui::icon("triangle-alert", "ui.warning")
                     : c.status == Status::Ok   ? ui::icon("check", "ui.success")
                                                : ui::icon("info", "ui.secondary_text"));
    item->setData(0, Qt::AccessibleDescriptionRole, QString::fromUtf8(app::status_name(c.status)));
    failed += c.status == Status::Fail ? 1 : 0;
  }
  const bool ghidra = ghidra_env::discover(store_).selected.has_value();
  missing_->setVisible(!ghidra);
  // The filled button is what's to be done: a folder chosen while there's no Ghidra, else Close.
  ui::set_kind(cancel_button(), ghidra ? ui::ButtonKind::Primary : ui::ButtonKind::Plain);
  ui::set_kind(choose_, ghidra ? ui::ButtonKind::Quiet : ui::ButtonKind::Primary);
  set_state(!ghidra ? tr("No Ghidra was found") : failed == 0 ? tr("Everything Geryon needs is in place") : tr("%n check(s) failed", nullptr, failed));
}

void SetupDialog::choose_install() {
  const QString dir = QFileDialog::getExistingDirectory(this, tr("Ghidra Folder"));
  if (dir.isEmpty()) return;
  show_notice({}, {}, {});  // what was said of the folder before
  auto install = ghidra_env::read_install(dir.toStdString());
  if (!install) {
    const QString title = tr("%1 isn't a Ghidra install").arg(dir);
    const QString why = QString::fromStdString(install.error().message);
    auto* another = new QAction(tr("Choose another folder"), this);
    auto* details = new QAction(tr("Details"), this);
    connect(another, &QAction::triggered, this, &SetupDialog::choose_install);
    connect(details, &QAction::triggered, this, [this, title, why] { show_details(this, title, why); });
    show_notice(title, {}, {another, details});
    return;
  }
  if (install->profile == nullptr) {
    auto* another = new QAction(tr("Choose another folder"), this);
    connect(another, &QAction::triggered, this, &SetupDialog::choose_install);
    show_notice(tr("This Geryon can't use Ghidra %1: it needs 12.2 or a release it has a profile for").arg(QString::fromStdString(install->version)), {}, {another});
    return;
  }
  save_install(install->root);
}

void SetupDialog::save_install(const std::filesystem::path& root) {
  auto set = store_.set(ghidra_env::keys::install_dir.name, root.string(), settings::Scope::User);
  const bool used = set.has_value();  // set, if not written: it holds until Geryon quits
  if (set) set = settings::save_scope(store_, settings::Scope::User, dirs_.user);
  if (set) {
    show_notice({}, {}, {});
  } else {
    const QString title = tr("The Ghidra folder couldn't be saved to your settings");
    const QString why = QString::fromStdString(set.error().message);
    auto* retry = new QAction(tr("Retry"), this);
    auto* details = new QAction(tr("Details"), this);
    connect(retry, &QAction::triggered, this, [this, root] { save_install(root); });
    connect(details, &QAction::triggered, this, [this, title, why] { show_details(this, title, why); });
    show_notice(title, used ? tr("It's used until Geryon quits.") : QString(), {retry, details});
  }
  run_checks();
}

void SetupDialog::show_notice(const QString& title, const QString& text, const QList<QAction*>& actions) {
  if (notice_ != nullptr) {
    notice_->hide();
    notice_->deleteLater();  // its own button's click may be what brings this
    notice_ = nullptr;
  }
  if (title.isEmpty()) return;
  auto* bar = new ui::NoticeBar("circle-x", title, text, actions, true, this);
  bar->setObjectName(QStringLiteral("SetupNotice"));
  for (QAction* action : actions) action->setParent(bar);
  body()->insertWidget(0, bar);
  bar->show();
  notice_ = bar;
}

}  // namespace geryon::gui
