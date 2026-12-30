// The Data Types panel's Export C Header: ExportToHeaderAction.

#include <QDialog>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QLabel>
#include <QPointer>
#include <QTreeView>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>
#include <map>
#include <memory>

#include "geryon/base/file.hh"
#include "geryon/edit/c_header.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

/// What a manager's export holds: the types in the tree's order, the selection's order across it.
struct Export {
  ProgramDocument* program = nullptr;
  ArchiveDocument* archive = nullptr;
  const program::DataTypeManager* types = nullptr;
  QString name;
  std::vector<std::int64_t> ids;
};

/// getFile's extension fix-up: .h added unless it ends .c, .h or .cpp (any case).
QString with_extension(QString path) {
  const QString lower = path.toLower();
  if (!lower.endsWith(QStringLiteral(".c")) && !lower.endsWith(QStringLiteral(".h")) && !lower.endsWith(QStringLiteral(".cpp"))) path += QStringLiteral(".h");
  return path;
}

/// The question before files on disk are written over: one file, or a folder's several at once.
Ask replace_question(const QStringList& existing) {
  Ask a;
  a.kind = AskKind::Destructive;
  if (existing.size() == 1) {
    const QFileInfo file(existing.front());
    a.title = DataTypesPanel::tr("Replace %1?").arg(file.fileName());
    a.body = DataTypesPanel::tr("%1 is on disk already. Replacing it can't be undone.").arg(file.absoluteFilePath().toHtmlEscaped());
    a.accept = DataTypesPanel::tr("Replace");
    return a;
  }
  QStringList names;
  for (const QString& path : existing) names << QStringLiteral("<b>%1</b>").arg(QFileInfo(path).fileName().toHtmlEscaped());
  const QString count = QString::number(existing.size());
  a.title = DataTypesPanel::tr("Replace %1 files in %2?").arg(count, QFileInfo(existing.front()).absolutePath());
  a.body = DataTypesPanel::tr("%1 are there already. Replacing them can't be undone.").arg(names.join(QStringLiteral(", ")));
  a.accept = DataTypesPanel::tr("Replace %1 files").arg(count);
  a.width = AskWidth::Medium;
  return a;
}

/// Where an export's text goes when its file couldn't be written: a file to try instead (none
/// when it's given up), and what's done once it's written there.
struct Elsewhere {
  std::function<QString()> choose;
  std::function<void(const QString&)> done;
};

void write_elsewhere(const QPointer<QWidget>& where, const Elsewhere& elsewhere, const std::shared_ptr<const std::string>& text);

/// A file that couldn't be written, on an error toast: its name, and its folder and the raw
/// message under Details; Choose another file writes the same text there.
void say_unwritten(QWidget* where, const QString& path, const Error& error, const Elsewhere& elsewhere, const std::shared_ptr<const std::string>& text) {
  Note note;
  note.details = QFileInfo(path).absolutePath() + QStringLiteral("\n\n") + qs(error.message);
  if (elsewhere.choose) {
    note.action = DataTypesPanel::tr("Choose another file");
    note.act = [w = QPointer<QWidget>(where), elsewhere, text] { write_elsewhere(w, elsewhere, text); };
  }
  notify_error(where, DataTypesPanel::tr("Couldn't write %1").arg(QFileInfo(path).fileName()), {}, std::move(note));
}

/// Writes the text to the file chosen, saying so again if that can't be written either.
void write_elsewhere(const QPointer<QWidget>& where, const Elsewhere& elsewhere, const std::shared_ptr<const std::string>& text) {
  if (where == nullptr || !elsewhere.choose) return;
  const QString path = elsewhere.choose();
  if (path.isEmpty()) return;
  if (auto w = write_file_atomic(path.toStdString(), *text); !w) return say_unwritten(where, path, w.error(), elsewhere, text);
  if (elsewhere.done) elsewhere.done(path);
}

}  // namespace

QString DataTypesPanel::choose_file(const QString& title, const QString& suggested, bool directory) {
  if (file_chooser_) return file_chooser_(title, suggested, directory);
  if (directory) return QFileDialog::getExistingDirectory(this, title, suggested);
  return QFileDialog::getSaveFileName(this, title, suggested, tr("C/C++ Files (*.h *.c *.cpp)"), nullptr, QFileDialog::DontConfirmOverwrite);
}

void DataTypesPanel::export_c_header() {
  // addToManager: each selected type to its own manager's list, a category or a root's types in
  // the tree's order; then ExportToHeaderAction.exportToC.
  std::vector<Export> exports;
  const auto export_of = [&](const DataTypesModel::Item& it) -> Export* {
    for (Export& e : exports) {
      if (e.program == it.program && e.archive == it.archive) return &e;
    }
    Export e;
    e.program = it.program;
    e.archive = it.archive;
    e.types = it.types;
    e.name = it.archive != nullptr ? it.archive->name() : it.program != nullptr ? it.program->name() : QString();
    exports.push_back(std::move(e));
    return &exports.back();
  };
  bool skipped = false;
  for (const QModelIndex& at : view_->selectionModel()->selectedRows()) {
    const DataTypesModel::Item it = model_->item(at);
    if (it.types == nullptr || (it.program == nullptr && it.archive == nullptr)) {
      skipped = true;  // the built-ins and a missing archive: none of their own to write
      continue;
    }
    Export* e = export_of(it);
    if (it.kind == DataTypesModel::NodeKind::Type) {
      e->ids.push_back(it.id);
    } else {
      for (const std::int64_t id : edit::tree_order(*it.types, it.kind == DataTypesModel::NodeKind::Root ? std::string("/") : it.path)) e->ids.push_back(id);
    }
  }
  std::erase_if(exports, [](const Export& e) { return e.ids.empty(); });
  if (exports.empty()) {
    Q_EMIT message(skipped ? tr("The built-in types aren't exported: they're each program's own") : tr("Nothing to export"));
    return;
  }
  // The order: the program, then the archives by name.
  std::ranges::stable_sort(exports, [](const Export& a, const Export& b) {
    if ((a.program != nullptr) != (b.program != nullptr)) return a.program != nullptr;
    return QString::compare(a.name, b.name, Qt::CaseInsensitive) < 0;
  });
  // The program in front's data organization, else each archive's own.
  ProgramDocument* program = program_ != nullptr && program_->loaded() ? program_.data() : nullptr;

  FormDialog dialog(this, QStringLiteral("export_c_header"), QSize(600, 0));
  dialog.setObjectName(QStringLiteral("export_c_dialog"));
  QStringList names;
  for (const Export& e : exports) names << e.name;
  dialog.set_title(tr("Export a C header"));
  dialog.set_state(tr("The types chosen of %1").arg(names.join(QStringLiteral(", "))));
  dialog.set_icon("file-output");
  auto* how = new QLabel(program != nullptr ? tr("They're laid out as %1 lays them out, with its compiler's data organization, as Ghidra lays them out "
                                                 "for the program in front.").arg(program->name())
                                            : tr("No program is open, so each archive's types are laid out as the archive lays them out."),
                         &dialog);
  how->setObjectName(QStringLiteral("export_c_layout"));
  how->setTextFormat(Qt::PlainText);
  how->setWordWrap(true);
  dialog.body()->addWidget(how);
  auto* compilable = new Switch(&dialog);
  compilable->setObjectName(QStringLiteral("export_c_compilable"));
  compilable->setAccessibleName(tr("A header a compiler takes"));
  compilable->setChecked(store_.get(keys::data_types_export_compilable));
  QWidget* compilable_row = option_row(tr("A header a compiler takes"), tr("Every name declared, fixed-width integers, and the layout asserted; off, Ghidra's own output"), compilable, &dialog);
  compilable_row->setToolTip(tr("Every name declared and valid C, the fixed-width integer types, packing and padding as the types have "
                                "them, and static assertions of the layout"));
  dialog.body()->addWidget(compilable_row);
  Switch* one = nullptr;
  if (exports.size() > 1) {
    one = new Switch(&dialog);
    one->setObjectName(QStringLiteral("export_c_one_file"));
    one->setAccessibleName(tr("One file for all"));
    one->setChecked(store_.get(keys::data_types_export_one_file));
    dialog.body()->addWidget(option_row(tr("One file for all"), tr("Off, a file for each, named after it"), one, &dialog));
  }
  dialog.set_accept(tr("Export…"));
  if (run_dialog(dialog) != QDialog::Accepted) return;
  const bool single = one != nullptr && one->isChecked();
  edit::CHeaderOptions options;
  options.compilable = compilable->isChecked();
  options.reserved_prefix = store_.get(keys::data_types_export_reserved_prefix);

  // The files: one chosen, or a folder for a file each (getFile's .h and overwrite question).
  QString start = qs(store_.get(keys::data_types_export_directory));
  if (start.isEmpty() || !QFileInfo(start).isDir()) start = QDir::homePath();
  std::vector<std::pair<std::vector<const Export*>, QString>> files;
  if (exports.size() == 1 || single) {
    const QString suggested = QDir(start).filePath((exports.size() == 1 ? exports.front().name : QStringLiteral("types")) + QStringLiteral(".h"));
    QString chosen = choose_file(tr("Select File For Export: %1").arg(names.join(QStringLiteral(", "))), suggested, false);
    if (chosen.isEmpty()) return;
    chosen = with_extension(chosen);
    std::vector<const Export*> all;
    for (const Export& e : exports) all.push_back(&e);
    files.emplace_back(std::move(all), chosen);
  } else {
    const QString folder = choose_file(tr("Select Folder For Export"), start, true);
    if (folder.isEmpty()) return;
    for (const Export& e : exports) files.emplace_back(std::vector<const Export*>{&e}, QDir(folder).filePath(e.name + QStringLiteral(".h")));
  }
  // Files there already: written over once asked, a folder's in one question.
  QStringList existing;
  for (const auto& [parts, path] : files) {
    if (QFileInfo::exists(path)) existing << QFileInfo(path).absoluteFilePath();
  }
  if (!existing.isEmpty()) {
    const Ask a = replace_question(existing);
    if (!(ask_ ? ask_(a.title, a.body) : ui::ask(this, a).accepted())) return;
  }
  if (!files.empty()) {
    // The folder, not the file (Ghidra keeps the file, which it then can't use).
    const QString folder = QFileInfo(files.front().second).absolutePath();
    (void)store_.set(keys::data_types_export_directory.name, settings::Value(folder.toStdString()), settings::Scope::User);
  }
  (void)store_.set(keys::data_types_export_compilable.name, settings::Value(options.compilable), settings::Scope::User);
  if (one != nullptr) (void)store_.set(keys::data_types_export_one_file.name, settings::Value(single), settings::Scope::User);

  QStringList written;
  for (const auto& [parts, path] : files) {
    // What failed, why in plain words, and what was written before it.
    QStringList exported;
    for (const Export* e : parts) exported << e->name;
    const QString couldnt = tr("Couldn't export %1 as C").arg(exported.join(QStringLiteral(", ")));
    const auto failed = [&](const QString& why, const Error& error) {
      const QString before = written.isEmpty() ? tr("Nothing was written.") : tr("Written before it: %1").arg(written.join(QStringLiteral(", ")));
      notify_error(this, couldnt, why + QLatin1Char(' ') + before + QStringLiteral("\n\n") + qs(error.message));
    };
    // The manager whose organization lays them out and whose built-ins open the file.
    edit::Editor* layout_editor = nullptr;
    if (program != nullptr) {
      auto e = program->editor();
      if (!e) return failed(tr("The types of %1 couldn't be opened.").arg(program->name()), e.error());
      layout_editor = *e;
    } else if (parts.front()->archive != nullptr) {
      layout_editor = &parts.front()->archive->editor();
    } else if (parts.front()->program != nullptr) {
      auto e = parts.front()->program->editor();
      if (!e) return failed(tr("The types of %1 couldn't be opened.").arg(parts.front()->program->name()), e.error());
      layout_editor = *e;
    }
    if (layout_editor == nullptr) continue;
    const auto own = [&](const Export& e) {
      if (program != nullptr) return e.program == program;
      return parts.front() == &e;
    };
    options.other_manager = std::ranges::any_of(parts, [&](const Export* e) { return !own(*e); });
    options.guard = QFileInfo(path).fileName().toStdString();
    std::map<std::int64_t, edit::DataTypePtr> made;
    std::vector<std::map<std::int64_t, edit::DataTypePtr>> made_each(parts.size());
    auto text = edit::write_c_header(*layout_editor, [&]() -> Result<std::vector<edit::DataTypePtr>> {
      std::vector<edit::DataTypePtr> out;
      for (std::size_t i = 0; i < parts.size(); ++i) {
        for (const std::int64_t id : parts[i]->ids) {
          auto t = edit::archive_type(*parts[i]->types, id, made_each[i]);
          if (!t) return std::unexpected(t.error());
          out.push_back(*t);
        }
      }
      return out;
    }, options);
    for (auto& m : made_each) edit::release_archive_types(m);
    if (!text) return failed(tr("They couldn't be written as C."), text.error());
    if (auto w = write_file_atomic(path.toStdString(), *text); !w) {
      // One file chosen: another can be, the same text written there.
      Elsewhere elsewhere;
      if (files.size() == 1) {
        const QPointer<DataTypesPanel> self(this);
        elsewhere.choose = [self, title = tr("Select File For Export: %1").arg(names.join(QStringLiteral(", "))), suggested = path]() -> QString {
          if (self == nullptr) return {};
          QString chosen = self->choose_file(title, suggested, false);
          if (chosen.isEmpty()) return {};
          chosen = with_extension(chosen);
          if (QFileInfo::exists(chosen)) {
            const Ask a = replace_question({QFileInfo(chosen).absoluteFilePath()});
            if (!(self->ask_ ? self->ask_(a.title, a.body) : ui::ask(self.data(), a).accepted())) return {};
          }
          return chosen;
        };
        elsewhere.done = [self](const QString& to) {
          if (self == nullptr) return;
          (void)self->store_.set(keys::data_types_export_directory.name, settings::Value(QFileInfo(to).absolutePath().toStdString()), settings::Scope::User);
          Q_EMIT self->message(tr("Successfully exported data type(s) to %1").arg(QFileInfo(to).absoluteFilePath()));
        };
      }
      return say_unwritten(this, path, w.error(), elsewhere, std::make_shared<const std::string>(std::move(*text)));
    }
    written << QFileInfo(path).absoluteFilePath();
  }
  Q_EMIT message(tr("Successfully exported data type(s) to %1").arg(written.join(QStringLiteral(", "))));
}

void DataTypesPanel::export_isf() {
  // ExportToIsfAction: a program must be in front, whose manager lays the types out and whose
  // symbols go with them; each chosen type of it, or of an archive (cloned into it).
  ProgramDocument* program = program_ != nullptr && program_->loaded() ? program_.data() : nullptr;
  if (program == nullptr) {
    notify_refusal(this, tr("Open a program first: its compiler lays the types out"));
    return;
  }
  std::vector<std::int64_t> own;
  std::map<const program::DataTypeManager*, std::vector<std::int64_t>> others;
  bool everything = false;
  for (const QModelIndex& at : view_->selectionModel()->selectedRows()) {
    const DataTypesModel::Item it = model_->item(at);
    if (it.types == nullptr || (it.program == nullptr && it.archive == nullptr)) continue;
    const bool mine = it.program == program;
    if (mine && it.kind == DataTypesModel::NodeKind::Root) {
      everything = true;
      continue;
    }
    std::vector<std::int64_t>& into = mine ? own : others[it.types];
    if (it.kind == DataTypesModel::NodeKind::Type) {
      into.push_back(it.id);
    } else {
      for (const std::int64_t id : edit::tree_order(*it.types, it.kind == DataTypesModel::NodeKind::Root ? std::string("/") : it.path)) into.push_back(id);
    }
  }
  QString start = qs(store_.get(keys::data_types_export_directory));
  if (start.isEmpty() || !QFileInfo(start).isDir()) start = QDir::homePath();
  // The file, .json added; asked again from where it failed when it can't be written.
  const QPointer<DataTypesPanel> self(this);
  const auto chooser = [self](const QString& suggested) {
    return [self, suggested]() -> QString {
      if (self == nullptr) return {};
      QString chosen = self->file_chooser_ ? self->file_chooser_(tr("Export Data Types (ISF)"), suggested, false)
                                           : QFileDialog::getSaveFileName(self.data(), tr("Export Data Types (ISF)"), suggested, tr("ISF (*.json)"));
      if (!chosen.isEmpty() && !chosen.endsWith(QStringLiteral(".json"), Qt::CaseInsensitive)) chosen += QStringLiteral(".json");
      return chosen;
    };
  };
  const QString path = chooser(QDir(start).filePath(program->name() + QStringLiteral(".json")))();
  if (path.isEmpty()) return;
  const QString couldnt = tr("Couldn't export the types of %1 as ISF").arg(program->name());
  auto e = program->editor();
  if (!e) {
    return notify_error(this, couldnt, tr("The types of %1 couldn't be opened. Nothing was written.").arg(program->name()) + QStringLiteral("\n\n") + qs(e.error().message));
  }
  edit::IsfOptions options;
  options.other_manager = !others.empty();
  options.dynamic_name = [program](const program::Address& a) -> std::optional<std::string> {
    if (!program->listing().has_dynamic_symbol(a)) return std::nullopt;
    return program->listing().dynamic_name(a);
  };
  std::map<std::int64_t, edit::DataTypePtr> made;
  std::vector<std::map<std::int64_t, edit::DataTypePtr>> made_other(others.size());
  auto text = edit::write_isf(**e, [&]() -> Result<std::vector<edit::DataTypePtr>> {
    std::vector<edit::DataTypePtr> out;
    if (everything) return out;  // every type of the program's
    const program::DataTypeManager& types = (*e)->types();
    for (const std::int64_t id : own) {
      auto t = edit::archive_type(types, id, made);
      if (!t) return std::unexpected(t.error());
      out.push_back(*t);
    }
    std::size_t i = 0;
    for (const auto& [manager, ids] : others) {
      for (const std::int64_t id : ids) {
        auto t = edit::archive_type(*manager, id, made_other[i]);
        if (!t) return std::unexpected(t.error());
        out.push_back(*t);
      }
      ++i;
    }
    return out;
  }, options);
  edit::release_archive_types(made);
  for (auto& m : made_other) edit::release_archive_types(m);
  if (!text) return notify_error(this, couldnt, tr("They couldn't be written as ISF. Nothing was written.") + QStringLiteral("\n\n") + qs(text.error().message));
  Elsewhere elsewhere;
  elsewhere.choose = chooser(path);
  elsewhere.done = [self](const QString& to) {
    if (self == nullptr) return;
    (void)self->store_.set(keys::data_types_export_directory.name, settings::Value(QFileInfo(to).absolutePath().toStdString()), settings::Scope::User);
    Q_EMIT self->message(tr("Wrote %1").arg(to));
  };
  if (auto w = write_file_atomic(path.toStdString(), *text); !w) {
    return say_unwritten(this, path, w.error(), elsewhere, std::make_shared<const std::string>(std::move(*text)));
  }
  elsewhere.done(path);
}

}  // namespace geryon::ui
