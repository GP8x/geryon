// Function ID's commands: see fid_commands.hh.

#include "geryon/ui/fid_commands.hh"

#include <QAction>
#include <QFileDialog>
#include <QPointer>
#include <QStatusBar>

#include "geryon/analysis/fid.hh"
#include "geryon/analysis/manager.hh"
#include "geryon/analysis/settings.hh"
#include "geryon/formats/fid/fid_writer.hh"
#include "geryon/ghidra_env/ghidra_env.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/store.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/editor_area.hh"
#include "geryon/ui/fid_dialogs.hh"
#include "geryon/ui/fid_tab.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/program_tab.hh"

namespace geryon::ui {

namespace {
QString qs(const std::string& s) { return QString::fromStdString(s); }
}  // namespace

FidCommands::FidCommands(MainWindow& window, CommandRegistry& commands, settings::Store& store) : QObject(&window), window_(window), store_(store) {
  const QString group = tr("Function ID");
  commands.add(QStringLiteral("fid.databases"), tr("Function ID Databases…"), group, [this] { databases(); }, "database");
  commands.add(QStringLiteral("fid.new_database"), tr("New Function ID Database…"), group, [this] { create(); });
  commands.add(QStringLiteral("fid.open_database"), tr("Open Function ID Database…"), group, [this] { open_asked(); });
  explain_ = commands.add(QStringLiteral("fid.explain"), tr("Explain Function ID"), group, [this] { explain_here(); });
  explain_->setToolTip(tr("What Function ID makes of the function at the cursor, and why: its hash, the library functions sharing it, their scores"));
  update();
}

void FidCommands::update() {
  const ProgramTab* tab = window_.editor().current_tab();
  explain_->setEnabled(tab != nullptr && tab->document() != nullptr && tab->document()->loaded());
}

FidTab* FidCommands::open(const std::filesystem::path& file) { return window_.open_fid(file); }

void FidCommands::databases() {
  const auto found = ghidra_env::discover(store_);
  if (!found.selected) {
    Note note;
    note.action = tr("Open Settings");
    note.act = [window = QPointer<MainWindow>(&window_)] {
      if (window != nullptr) window->show_setting(QString::fromUtf8(ghidra_env::keys::install_dir.name.data(), static_cast<qsizetype>(ghidra_env::keys::install_dir.name.size())));
    };
    notify(&window_, tr("Couldn't find the Ghidra install, so the Function ID databases can't be listed"), Tone::Error, std::move(note));
    return;
  }
  FidDatabasesDialog dialog(store_, found.selected->root, &window_);
  if (dialog.exec() != QDialog::Accepted) return;
  for (const std::filesystem::path& f : dialog.to_open()) open(f);
}

void FidCommands::create() {
  // The chooser doesn't ask to replace a file: an existing one is refused below, .fidb added or not.
  const QString to = QFileDialog::getSaveFileName(&window_, tr("New Function ID Database"), QString(), tr("Function ID databases (*.fidb)"), nullptr,
                                                  QFileDialog::DontConfirmOverwrite);
  if (to.isEmpty()) return;
  std::filesystem::path file = to.toStdString();
  if (file.extension() != ".fidb") file += ".fidb";
  // Either refusal offers the chooser again.
  Note again;
  again.action = tr("Choose another file");
  again.act = [self = QPointer<FidCommands>(this)] {
    if (self != nullptr) self->create();
  };
  std::error_code ec;
  if (std::filesystem::exists(file, ec)) {
    again.details = qs(file.string());
    notify(&window_, tr("%1 already exists, so no database was made").arg(qs(file.filename().string())), Tone::Error, std::move(again));
    return;
  }
  auto made = formats::fid::Writer::create();
  if (made) {
    if (auto r = made->save_packed(file); !r) made = std::unexpected(r.error());
  }
  if (!made) {
    notify_error(&window_, tr("Couldn't create %1").arg(qs(file.filename().string())), tr("%1: %2").arg(qs(file.string()), qs(made.error().message)), std::move(again));
    return;
  }
  // FidFileManager.createNewFidDatabase: made and added to those in use.
  settings::StringList added = store_.get(analysis::keys::fid_added);
  if (const auto found = ghidra_env::discover(store_); found.selected) {
    added.push_back(analysis::fid_setting_path(std::filesystem::absolute(file).lexically_normal().string(), found.selected->root));
    (void)store_.set(analysis::keys::fid_added.name, added, settings::Scope::User);
  }
  open(file);
}

void FidCommands::open_asked() {
  const QString file =
      QFileDialog::getOpenFileName(&window_, tr("Open Function ID Database"), QString(), tr("Function ID databases (*.fidb *.fidbf);;All files (*)"));
  if (!file.isEmpty()) open(file.toStdString());
}

void FidCommands::explain_here() {
  const ProgramTab* tab = window_.editor().current_tab();
  if (tab == nullptr || tab->document() == nullptr || tab->view() == nullptr) return;
  const QString problem = explain(tab->document(), tab->view()->cursor_address());
  if (!problem.isEmpty()) window_.say(problem);
}

QString FidCommands::explain(const std::shared_ptr<ProgramDocument>& document, program::Address at) {
  if (!document->loaded()) return tr("The program isn't open yet.");
  if (document->analyzing()) return tr("Explain Function ID waits for analysis to finish.");
  listing::ListingModel& model = document->listing();
  const program::Function* f = model.function_containing(at);
  if (f == nullptr) return tr("There's no function here.");
  analysis::Manager manager(model, document->install_root());
  manager.set_function_id_files(store_.get(analysis::keys::fid_added), store_.get(analysis::keys::fid_inactive));
  auto explained = analysis::explain_function_id(manager, *f);
  if (!explained) return qs(explained.error().message);
  const QString name = f->symbol != nullptr ? qs(model.symbols().name(*f->symbol)) : qs(program::ghidra_address_string(f->entry));
  show_fid_explanation(*explained, name, &window_);
  return {};
}

}  // namespace geryon::ui
