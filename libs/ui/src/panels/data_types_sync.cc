// The Data Types panel's sync with source archives and Compare.

#include <QDialog>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QVBoxLayout>

#include <algorithm>
#include <map>
#include <set>

#include "geryon/changeset/changeset.hh"
#include "geryon/compat/compat.hh"
#include "geryon/db/db_settings.hh"
#include "geryon/edit/editor.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

using program::DataTypeManager;
using program::DataTypeRecord;
using program::TypeKind;

QString qs(const std::string& s) { return QString::fromStdString(s); }

constexpr std::int64_t kLocal = 0, kBuiltin = 1;

QJsonObject op(const char* name, std::initializer_list<std::pair<const char*, QString>> fields) {
  QJsonObject o{{QStringLiteral("op"), QString::fromLatin1(name)}};
  for (const auto& [k, v] : fields) o.insert(QString::fromLatin1(k), v);
  return o;
}

/// The source archives a manager took types from (getSourceArchives: not its own, not the
/// built-ins), by name.
std::vector<std::pair<std::string, std::int64_t>> sources_of(const DataTypeManager& types) {
  std::vector<std::pair<std::string, std::int64_t>> out;
  for (const auto& [key, record] : types.source_archives()) {
    if (key == kLocal || key == kBuiltin || record.id == types.universal_id() || record.type == 0) continue;
    out.emplace_back(record.name, key);
  }
  std::ranges::sort(out);
  return out;
}

bool writable(const DataTypesModel::Item& it) {
  return (it.archive != nullptr && it.archive->editable()) || (it.program != nullptr && it.program->read_only_reason().isEmpty());
}

/// The program's or archive's name at `it`.
QString name_of(const DataTypesModel::Item& it) {
  return it.archive != nullptr ? it.archive->name() : it.program != nullptr ? it.program->name() : QString();
}

/// "<what failed>: <name> can't be changed (<why>)", without the why when there's none.
QString cant_change(const QString& what, const QString& name, const QString& why) {
  if (why.isEmpty()) return DataTypesPanel::tr("%1: %2 can't be changed").arg(what, name);
  return DataTypesPanel::tr("%1: %2 can't be changed (%3)").arg(what, name, why);
}

/// Says on a toast that a program or archive can't be changed (DataTypeUtils'
/// showUnmodifiableArchiveErrorMessage): `what` is what couldn't be done ("Couldn't commit
/// point"), `to` what opening it for editing is for ("commit point"). A file archive open
/// read-only offers to open it for editing.
void refuse(DataTypesPanel* panel, ProgramDocument* program, ArchiveDocument* archive, const QString& what, const QString& to) {
  if (program != nullptr) return notify_error(panel, cant_change(what, program->name(), program->read_only_reason()));
  if (archive == nullptr) return;
  if (archive->kind() != ArchiveDocument::Kind::File || !archive->read_only_reason().isEmpty()) {
    return notify_error(panel, cant_change(what, archive->name(), archive->read_only_reason()));
  }
  Note note;
  note.action = DataTypesPanel::tr("Open for editing");
  note.act = [p = QPointer<DataTypesPanel>(panel), a = QPointer<ArchiveDocument>(archive)] {
    if (p != nullptr && a != nullptr) p->set_editing(a, true);
  };
  notify(panel, DataTypesPanel::tr("%1 is open read-only: open it for editing to %2").arg(archive->name(), to), Tone::Warning, std::move(note));
}

/// Takes back the step of that name at `it` (a program or an archive) while it's the last, for
/// an act that failed part way: false if it couldn't be.
bool take_back(const DataTypesModel::Item& it, const QString& step) {
  if (it.archive != nullptr) return it.archive->can_undo() && it.archive->undo_name() == step && it.archive->undo().has_value();
  if (it.program == nullptr || !it.program->can_undo() || it.program->undo_name() != step || !it.program->undo().has_value()) return false;
  it.program->discard_redo();
  return true;
}

/// A toast's Undo of the last step at `it` (a program or an archive), made right after it.
std::function<void()> undo_at(QWidget* where, const DataTypesModel::Item& it) {
  if (it.archive != nullptr) return undo_last(where, it.archive);
  if (it.program != nullptr) return undo_last(where, it.program);
  return {};
}

}  // namespace

ArchiveDocument* DataTypesPanel::open_archive(std::int64_t universal_id) const {
  for (ArchiveDocument* a : archives_.archives()) {
    if (a->types().universal_id() == universal_id) return a;
  }
  return nullptr;
}

std::optional<std::int64_t> DataTypesPanel::source_of(const DataTypesModel::Item& it) {
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr) return std::nullopt;
  const DataTypeRecord* t = it.types->find(it.id);
  if (t == nullptr || t->kind == TypeKind::Pointer || t->kind == TypeKind::Array) return std::nullopt;
  if (t->source_archive == kLocal || t->source_archive == kBuiltin || t->source_archive == it.types->universal_id()) return std::nullopt;
  if (!it.types->source_archives().contains(t->source_archive)) return std::nullopt;
  return t->source_archive;
}

int DataTypesPanel::run_dialog(QDialog& dialog) { return run_dialog_ ? run_dialog_(dialog) : dialog.exec(); }

Result<void> DataTypesPanel::apply_with_sources(const DataTypesModel::Item& at, const QString& label, const QJsonArray& items) {
  const QJsonObject set{{QStringLiteral("changeset"), 1}, {QStringLiteral("label"), label}, {QStringLiteral("items"), items}};
  auto changes = changeset::from_json(QJsonDocument(set).toJson(QJsonDocument::Compact).toStdString());
  if (!changes) return std::unexpected(changes.error());
  const auto sources = [this](const std::string& name) { return source_types(name); };
  if (at.archive != nullptr) {
    auto r = at.archive->apply(*changes, sources);
    if (!r) return std::unexpected(r.error());
    return {};
  }
  if (at.program != nullptr) {
    auto r = at.program->apply_changeset(*changes, sources);
    program_edited_->stop();
    model_->refresh_program();
    return r;
  }
  return fail(Errc::PermissionDenied, "built-in types can't be changed");
}

SyncDialog::Host DataTypesPanel::sync_host(const DataTypesModel::Item& client, std::int64_t archive_id) {
  SyncDialog::Host h;
  QPointer<ArchiveDocument> archive = client.archive;
  QPointer<ProgramDocument> program = client.program;
  h.client_name = archive != nullptr ? archive->name() : program != nullptr ? program->name() : QString();
  h.client_types = [archive, program]() -> const DataTypeManager* {
    if (archive != nullptr) return &archive->types();
    if (program != nullptr && program->loaded()) return &program->listing().types();
    return nullptr;
  };
  h.client_read_only = [archive, program]() -> QString {
    if (archive != nullptr) {
      if (archive->editable()) return {};
      return archive->read_only_reason().isEmpty() ? tr("it isn't open for editing") : archive->read_only_reason();
    }
    if (program != nullptr) return program->read_only_reason();
    return tr("it's closed");
  };
  h.source = [this, archive_id] { return open_archive(archive_id); };
  h.client_ref = source_name(client);
  h.apply_client = [this, archive, program](const changeset::ChangeSet& changes) -> Result<void> {
    const auto sources = [this](const std::string& name) { return source_types(name); };
    if (archive != nullptr) {
      auto r = archive->apply(changes, sources);
      if (!r) return std::unexpected(r.error());
      return {};
    }
    if (program != nullptr) {
      auto r = program->apply_changeset(changes, sources);
      program_edited_->stop();
      model_->refresh_program();
      return r;
    }
    return fail(Errc::NotFound, "it's closed");
  };
  h.sources = [this](const std::string& name) { return source_types(name); };
  h.open_source = [this, client_types = h.client_types, archive_id](std::function<void(Result<ArchiveDocument*>)> done) {
    const DataTypeManager* types = client_types();
    const auto record = types != nullptr ? types->source_archives().find(archive_id) : decltype(types->source_archives().end()){};
    if (types == nullptr || record == types->source_archives().end()) return done(fail(Errc::NotFound, "no such source archive"));
    const auto place = archives_.place_for(record->second);
    if (!place) return done(fail(Errc::NotFound, tr("it isn't on the archive paths or in the project").toStdString()));
    archives_.open(*place, std::move(done));
  };
  h.open_for_editing = [this](ArchiveDocument* a) -> Result<void> {
    const compat::Profile* profile = archives_.profile();
    if (profile == nullptr) return fail(Errc::NotFound, "no Ghidra profile");
    return a->open_for_editing(*profile, db::unpack_options(store_));
  };
  h.edit_archive_paths = [this] { edit_archive_paths(); };
  h.client_undo_name = [archive, program]() -> QString {
    if (archive != nullptr) return archive->can_undo() ? archive->undo_name() : QString();
    if (program != nullptr) return program->can_undo() ? program->undo_name() : QString();
    return {};
  };
  h.undo_client = [archive, program]() -> Result<void> {
    if (archive != nullptr) return archive->undo();
    if (program != nullptr) return program->undo();
    return fail(Errc::NotFound, "it's closed");
  };
  return h;
}

void DataTypesPanel::open_sync(const DataTypesModel::Item& client, std::int64_t archive_id, std::int64_t select) {
  if (client.archive == nullptr && client.program == nullptr) return;
  if (sync_dialog_ != nullptr) sync_dialog_->close();
  auto* dialog = new SyncDialog(sync_host(client, archive_id), archive_id, code_font(store_), this);
  if (ask_) dialog->set_asker(ask_);
  sync_dialog_ = dialog;
  // Read again as either side changes, or the archive opens or closes.
  QPointer<SyncDialog> self = dialog;
  const auto again = [self] {
    if (self != nullptr) QTimer::singleShot(0, self, [self] {
        if (self != nullptr) self->reload();
      });
  };
  if (client.archive != nullptr) connect(client.archive, &ArchiveDocument::changed, dialog, again);
  if (client.program != nullptr) connect(client.program, &ProgramDocument::edited, dialog, again);
  connect(&archives_, &ArchiveRegistry::added, dialog, [this, dialog, archive_id, again](ArchiveDocument* a) {
    if (a->types().universal_id() != archive_id) return;
    connect(a, &ArchiveDocument::changed, dialog, again);
    connect(a, &ArchiveDocument::state_changed, dialog, again);
    again();
  });
  connect(&archives_, &ArchiveRegistry::removing, dialog, [archive_id, again](ArchiveDocument* a) {
    if (a->types().universal_id() == archive_id) again();
  });
  if (ArchiveDocument* source = open_archive(archive_id)) {
    connect(source, &ArchiveDocument::changed, dialog, again);
    connect(source, &ArchiveDocument::state_changed, dialog, again);
  }
  if (select != 0) dialog->select(select);
  dialog->show();
  dialog->raise();
}

void DataTypesPanel::sync_one(SyncDialog::Op which) {
  // CommitSingleDataTypeAction, UpdateSingleDataTypeAction and RevertDataTypeAction.
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  const auto archive_id = source_of(it);
  if (!archive_id) return;
  const DataTypeRecord* t = it.types->find(it.id);
  const auto record = it.types->source_archives().find(*archive_id);
  const QString name = qs(record->second.name);
  const QString type = qs(t->name);
  const DataTypesModel::Sync state = model_->sync_of(*it.types, *t);
  ArchiveDocument* source = open_archive(*archive_id);
  const QString from = source != nullptr ? QStringLiteral("archive:") + source->location() : QString();
  const QString path = qs(it.types->path(it.id));
  // The archive isn't open: the toast offers to open it, found by name as the sync window finds it.
  const auto open_it = [this, wanted = record->second, name] {
    Note note;
    note.action = tr("Open %1").arg(name);
    note.act = [self = QPointer<DataTypesPanel>(this), wanted, name] {
      if (self == nullptr) return;
      const auto place = self->archives_.place_for(wanted);
      if (!place) {
        Note paths;
        paths.action = tr("Edit archive paths");
        paths.act = [self] {
          if (self != nullptr) self->edit_archive_paths();
        };
        return notify_error(self.data(), tr("Couldn't open %1: it isn't on the archive paths or in the project").arg(name), {}, std::move(paths));
      }
      self->archives_.open(*place, [self, name](Result<ArchiveDocument*> r) {
        if (!r && self != nullptr) notify_error(self.data(), tr("Couldn't open %1").arg(name), qs(r.error().message));
      });
    };
    return note;
  };
  if (which == SyncDialog::Op::Commit) {
    const QString what = tr("Couldn't commit %1").arg(type);
    if (source == nullptr) return notify_error(this, tr("%1: %2 isn't open").arg(what, name), {}, open_it());
    if (!source->editable()) return refuse(this, nullptr, source, what, tr("commit %1").arg(type));
    if (!writable(it)) return refuse(this, it.program, it.archive, what, tr("commit %1").arg(type));
    // Asked once it can be done: what's lost is in the archive, beyond this one's undo.
    if (state == DataTypesModel::Sync::Conflict) {
      Ask a;
      a.kind = AskKind::Warning;
      a.title = tr("Overwrite the changes to %1 in %2?").arg(type, name);
      a.body = tr("%1 changed in <b>%2</b> after it was last synced. Committing replaces that change with this one; undo in %2 brings it back until "
                  "it's saved.")
                   .arg(type.toHtmlEscaped(), name.toHtmlEscaped());
      a.accept = tr("Commit");
      if (!(ask_ ? ask_(a.title, a.body) : ui::ask(this, a).accepted())) return;
    }
    // DataTypeSynchronizer.commit: "Update DataType Sync Time" here, "Commit Datatype Changes"
    // there, then the clean-up. All or nothing: a failure takes back the steps before it.
    const auto failed = [&](const Error& error, const QString& before) {
      notify_error(this, tr("Couldn't commit %1 to %2").arg(type, name), before.isEmpty() ? qs(error.message) : before + QStringLiteral("\n\n") + qs(error.message));
    };
    const QString marked = tr("Update DataType Sync Time"), committed = tr("Commit Datatype Changes");
    DataTypesModel::Item there;
    there.archive = source;
    auto r = apply_with_sources(it, marked,
                                QJsonArray{[&] {
                                             QJsonObject o = op("type_associate", {{"type", path}, {"archive", from}});
                                             o.insert(QStringLiteral("commit"), true);
                                             return o;
                                           }(),
                                           op("type_sync_mark", {{"type", path}})});
    if (!r) return failed(r.error(), {});
    r = apply_with_sources(there, committed, QJsonArray{op("type_commit", {{"type", path}, {"from", qs(source_name(it))}})});
    if (!r) {
      const bool back = take_back(it, marked);
      return failed(r.error(), back ? tr("Nothing changed.") : tr("%1 was marked synced here before it failed.").arg(type));
    }
    r = apply_with_sources(it, tr("Sync datatypes"), QJsonArray{op("archive_sync_clean", {{"from", from}})});
    if (!r) {
      const bool back = take_back(there, committed) && take_back(it, marked);
      return failed(r.error(), back ? tr("Nothing changed.") : tr("Part of it was done before it failed: undo takes it back."));
    }
    return;
  }
  // Update, and Revert (the same update).
  const bool revert = which == SyncDialog::Op::Revert;
  const QString what = revert ? tr("Couldn't revert %1").arg(type) : tr("Couldn't update %1").arg(type);
  if (!writable(it)) return refuse(this, it.program, it.archive, what, revert ? tr("revert %1").arg(type) : tr("update %1").arg(type));
  if (source == nullptr) return notify_error(this, tr("%1: %2 isn't open").arg(what, name), {}, open_it());
  QString there_name = qs(t->name);
  if (const edit::SyncIndex index(source->types()); const DataTypeRecord* s = index.type_of(*t)) there_name = qs(s->name);
  auto r = apply_with_sources(it, tr("Update Datatype %1").arg(there_name),
                              QJsonArray{op("type_update", {{"type", path}, {"from", from}}), op("archive_sync_clean", {{"from", from}})});
  if (!r) return notify_error(this, revert ? what : tr("Couldn't update %1 from %2").arg(type, name), qs(r.error().message));
  // A conflict's changes here were replaced: said, with Undo (the update is one step).
  if (!revert && state == DataTypesModel::Sync::Conflict) {
    Note note;
    note.undo = undo_at(this, it);
    notify(this, tr("Updated %1 from %2; its changes here were replaced").arg(type, name), Tone::Warning, std::move(note));
  }
}

void DataTypesPanel::commit_selected() { sync_one(SyncDialog::Op::Commit); }
void DataTypesPanel::update_selected() { sync_one(SyncDialog::Op::Update); }
void DataTypesPanel::revert_selected() { sync_one(SyncDialog::Op::Revert); }

void DataTypesPanel::disassociate_selected() {
  // DisassociateDataTypeAction: the associated types selected, by the manager they're in.
  struct Client {
    DataTypesModel::Item item;
    std::vector<std::string> paths;
    std::set<std::int64_t> archives;
  };
  std::map<std::string, Client> clients;
  int n = 0;
  for (const QModelIndex& at : view_->selectionModel()->selectedRows()) {
    const DataTypesModel::Item it = model_->item(at);
    const auto archive_id = source_of(it);
    if (!archive_id) continue;
    Client& c = clients[source_name(it)];
    c.item = it;
    c.paths.push_back(it.types->path(it.id));
    c.archives.insert(*archive_id);
    ++n;
  }
  if (n == 0) return;
  for (const auto& [ref, c] : clients) {
    if (!writable(c.item)) return refuse(this, c.item.program, c.item.archive, tr("Couldn't disassociate the types"), tr("disassociate its types"));
  }
  // The archives they came from, by name, for what's said.
  QStringList archives;
  for (const auto& [ref, c] : clients) {
    for (const std::int64_t id : c.archives) {
      const auto record = c.item.types->source_archives().find(id);
      if (record != c.item.types->source_archives().end() && !archives.contains(qs(record->second.name))) archives << qs(record->second.name);
    }
  }
  // Not asked: each program's or archive's disassociation is one step of its undo, and the toast
  // takes them all back. All or nothing: a failure takes back those done before it.
  const QString label = tr("Disassociate From Archive");
  std::vector<DataTypesModel::Item> done;
  std::vector<std::function<void()>> undos;
  for (const auto& [ref, c] : clients) {
    QJsonArray items;
    for (const std::string& path : c.paths) items.append(op("type_disassociate", {{"type", qs(path)}}));
    // reSyncOutOfSyncInTimeOnlyDataTypes for each archive that's open.
    for (const std::int64_t id : c.archives) {
      if (ArchiveDocument* source = open_archive(id)) items.append(op("archive_sync_clean", {{"from", QStringLiteral("archive:") + source->location()}}));
    }
    if (auto r = apply_with_sources(c.item, label, items); !r) {
      bool back = true;
      for (const DataTypesModel::Item& d : done) back = take_back(d, label) && back;
      QString details = qs(r.error().message);
      if (!done.empty()) details = (back ? tr("Nothing changed.") : tr("Some were disassociated before it failed: undo takes them back.")) + QStringLiteral("\n\n") + details;
      return notify_error(this, archives.size() == 1 ? tr("Couldn't disassociate the types from %1").arg(archives.front()) : tr("Couldn't disassociate the types from their archives"),
                          details);
    }
    done.push_back(c.item);
    if (auto back = undo_at(this, c.item)) undos.push_back(std::move(back));
  }
  Note note;
  note.undo = [undos] {
    for (const auto& back : undos) back();
  };
  QString text;
  if (archives.size() != 1) text = tr("Disassociated %1 types from their archives").arg(n);
  else if (n == 1) text = tr("Disassociated 1 type from %1").arg(archives.front());
  else text = tr("Disassociated %1 types from %2").arg(QString::number(n), archives.front());
  notify(this, text, Tone::Success, std::move(note));
}

void DataTypesPanel::associate_selected() {
  // AssociateDataTypeAction: types of the program, none built in.
  std::vector<DataTypesModel::Item> chosen;
  for (const QModelIndex& at : view_->selectionModel()->selectedRows()) {
    const DataTypesModel::Item it = model_->item(at);
    if (it.kind != DataTypesModel::NodeKind::Type || it.source == DataTypesModel::SourceKind::BuiltIn) continue;
    if (it.program == nullptr) return;  // archive to archive isn't Ghidra's
    chosen.push_back(it);
  }
  if (chosen.empty()) return;
  const DataTypesModel::Item& first = chosen.front();
  if (!writable(first)) return refuse(this, first.program, first.archive, tr("Couldn't associate the types"), tr("associate the types"));
  if (const auto taken = std::ranges::count_if(chosen, [](const DataTypesModel::Item& it) { return source_of(it).has_value(); }); taken > 0) {
    const int count = static_cast<int>(taken), total = static_cast<int>(chosen.size());
    QString text;
    if (count == total) text = total == 1 ? tr("The selected type already comes from an archive") : tr("The %1 selected types already come from an archive").arg(total);
    else if (count == 1) text = tr("1 of the %1 selected types already comes from an archive").arg(total);
    else text = tr("%1 of the %2 selected types already come from an archive").arg(QString::number(count), QString::number(total));
    return notify(this, text, Tone::Warning);
  }
  std::vector<ArchiveDocument*> candidates = archives_.archives();
  std::ranges::sort(candidates, [](ArchiveDocument* a, ArchiveDocument* b) { return QString::compare(a->name(), b->name(), Qt::CaseInsensitive) < 0; });
  if (candidates.empty()) {
    // The archive menu offers Open File Archive and Open Project Archive.
    Note note;
    note.action = tr("Open archive");
    note.act = [self = QPointer<DataTypesPanel>(this)] {
      if (self == nullptr) return;
      // Its button may be under the bar's ··· menu for now.
      const QWidget* under = self->archive_menu_->isVisible() ? static_cast<QWidget*>(self->archive_menu_) : self->view_;
      self->archive_menu_->menu()->popup(under->mapToGlobal(under == self->view_ ? QPoint() : QPoint(0, under->height())));
    };
    return notify(this, tr("No archive is open to associate the types with"), Tone::Warning, std::move(note));
  }
  // "Choose New Source Archive": a picker of the open archives, the category under it checked
  // as it's typed, the button waiting for an archive open for editing and a category that will do.
  const int count = static_cast<int>(chosen.size());
  Picker k;
  k.title = tr("Associate %n type(s) with which archive?", nullptr, count);
  k.body = tr("Each is copied into the archive, in the category below, and kept in sync with it from then on.");
  k.icon = "link";
  k.columns = {{tr("Archive")}, {tr("Where"), true}, {tr("Editing")}};
  k.accept = tr("Associate %n type(s)", nullptr, count);
  const auto cells_of = [this](ArchiveDocument* a) { return QStringList{a->name(), a->location(), a->editable() ? tr("open for editing") : tr("read-only")}; };
  // It starts on the first that's open for editing, if there is one.
  k.current = -1;
  k.note = tr("Choose the archive they're copied into.");
  for (ArchiveDocument* a : candidates) {
    PickerRow row;
    row.cells = cells_of(a);
    if (k.current < 0 && a->editable()) k.current = static_cast<int>(k.rows.size());
    k.rows.push_back(std::move(row));
  }
  // new CategoryPath(text): from the root, no empty name (Ghidra throws instead).
  const auto well_formed = [](const QString& text) {
    return text.startsWith(QLatin1Char('/')) && !(text.size() > 1 && text.endsWith(QLatin1Char('/'))) && !text.contains(QStringLiteral("//"));
  };
  // The category as typed, kept here: the field goes with the picker.
  QString typed = QStringLiteral("/");
  k.wire = [&](QVBoxLayout* under, std::function<void()> recheck) {
    auto* line = new QHBoxLayout;
    line->addWidget(new QLabel(tr("Category")));
    auto* category = new QLineEdit(typed);
    category->setObjectName(QStringLiteral("associate_category"));
    category->setPlaceholderText(tr("/ for the root"));
    line->addWidget(category, 1);
    under->addLayout(line);
    connect(category, &QLineEdit::textChanged, category, [&typed, recheck](const QString& text) {
      typed = text;
      recheck();
    });
  };
  k.live = [&](int row, int) {
    ArchiveDocument* to = candidates[static_cast<std::size_t>(row)];
    PickerLive said;
    const QString text = typed.trimmed();
    if (!to->editable()) {
      said.hold = true;
      if (to->kind() == ArchiveDocument::Kind::File && to->read_only_reason().isEmpty()) {
        // Opened for editing from the footer, the row is drawn and judged again as it is then.
        said.note = tr("<b>%1</b> is read-only: open it for editing first.").arg(to->name().toHtmlEscaped());
        said.action = tr("Open for editing");
        said.act = [this, to, cells_of] {
          set_editing(to, true);
          return cells_of(to);
        };
      } else {
        const QString why = to->read_only_reason();
        said.note = why.isEmpty() ? tr("<b>%1</b> can't be changed.").arg(to->name().toHtmlEscaped())
                                  : tr("<b>%1</b> can't be changed: %2").arg(to->name().toHtmlEscaped(), why.toHtmlEscaped());
      }
    } else if (text.isEmpty()) {
      said.note = tr("Say which category: / is the root.");
      said.hold = true;
    } else if (!well_formed(text)) {
      said.note = tr("A category is a path from the root: /name/name");
      said.hold = true;
    } else {
      const auto paths = to->types().category_paths();
      const bool missing = text != QLatin1String("/") && std::ranges::find(paths, text.toStdString()) == paths.end();
      said.note = missing ? tr("%1 isn't in %2 yet: associating makes it. Undo takes it back here and in %2.").arg(text.toHtmlEscaped(), to->name().toHtmlEscaped())
                          : tr("Undo takes it back here and in %1.").arg(to->name().toHtmlEscaped());
    }
    return said;
  };
  const std::optional<PickedRow> picked = pick_in_dialog(this, k);
  if (!picked) return;
  ArchiveDocument* to = candidates[static_cast<std::size_t>(picked->row)];
  const QString into_category = typed.trimmed();
  const QString target = QStringLiteral("archive:") + to->location();
  // DataTypeTreeCopyMoveTask: associated first ("Associate Data Types"), then copied there with
  // the conflict mode ("Copy/Move Category/DataType"); to the root, each in its own category.
  const std::string mode = store_.get(keys::data_types_conflict_mode);
  const QString handler = mode == "use_existing"            ? QStringLiteral("keep")
                          : mode == "replace_existing"      ? QStringLiteral("replace")
                          : mode == "replace_empty_structs" ? QStringLiteral("replace_empty")
                                                            : QStringLiteral("default");
  QJsonArray here, there;
  for (const DataTypesModel::Item& it : chosen) {
    const QString path = qs(it.types->path(it.id));
    here.append(op("type_associate", {{"type", path}, {"archive", target}}));
    there.append(op("type_copy", {{"type", path}, {"category", into_category}, {"from", qs(source_name(first))}, {"handler", handler}}));
  }
  const QString associated = tr("Associate Data Types");
  if (auto r = apply_with_sources(first, associated, here); !r) {
    return notify_error(this, tr("Couldn't associate the types with %1").arg(to->name()), qs(r.error().message));
  }
  DataTypesModel::Item into;
  into.archive = to;
  if (auto r = apply_with_sources(into, tr("Copy/Move Category/DataType"), there); !r) {
    // All or nothing: the association here taken back.
    const QString why = take_back(first, associated)
                            ? tr("Nothing changed.")
                            : tr("They're associated with %1 here, but it doesn't have them. Undo here takes the association back.").arg(to->name());
    notify_error(this, tr("Couldn't copy the types into %1").arg(to->name()), why + QStringLiteral("\n\n") + qs(r.error().message));
  }
}

void DataTypesPanel::update_source_names(const DataTypesModel::Item& client) {
  // UpdateSourceArchiveNamesAction.
  if (client.types == nullptr) return;
  QJsonArray items;
  for (const auto& [name, id] : sources_of(*client.types)) {
    ArchiveDocument* open = open_archive(id);
    if (open != nullptr && open->name().toStdString() != name) items.append(op("archive_source_name", {{"from", QStringLiteral("archive:") + open->location()}}));
  }
  if (items.isEmpty()) return;
  if (auto r = apply_with_sources(client, tr("Update Source Archive Names"), items); !r) {
    notify_error(this, tr("Couldn't update the archive names in %1").arg(name_of(client)), qs(r.error().message));
  }
}

void DataTypesPanel::refresh_sync_on_open() {
  // Refresh Sync Indicators once for each pair of a client and its source archive, both open.
  if (!store_.get(keys::data_types_sync_refresh_on_open)) return;
  std::vector<DataTypesModel::Item> clients;
  if (program_ != nullptr && program_->loaded()) {
    DataTypesModel::Item it;
    it.program = program_;
    it.types = &program_->listing().types();
    clients.push_back(it);
  }
  for (ArchiveDocument* a : archives_.archives()) {
    DataTypesModel::Item it;
    it.archive = a;
    it.types = &a->types();
    clients.push_back(it);
  }
  for (const DataTypesModel::Item& client : clients) {
    if (!writable(client)) continue;
    for (const auto& [name, id] : sources_of(*client.types)) {
      ArchiveDocument* source = open_archive(id);
      if (source == nullptr) continue;
      const std::string pair = source_name(client) + "\n" + std::to_string(id);
      if (!refreshed_.insert(pair).second) continue;
      const QJsonArray items{op("archive_refresh_sync", {{"from", QStringLiteral("archive:") + source->location()}})};
      if (auto r = apply_with_sources(client, tr("Sync '%1' data types").arg(qs(name)), items); !r) {
        notify_refusal(this, tr("Couldn't refresh the sync with %1: %2").arg(qs(name), qs(r.error().message)));
      }
    }
  }
}

void DataTypesPanel::compare_selected() {
  // CompareDataTypesAction: the other type picked from every type of the open program and
  // archives, the selected type's own first.
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr || (it.program == nullptr && it.archive == nullptr)) return;
  struct Manager {
    QString name;
    ProgramDocument* program = nullptr;
    ArchiveDocument* archive = nullptr;
    const DataTypeManager* types = nullptr;
  };
  std::vector<Manager> managers;
  if (program_ != nullptr && program_->loaded()) managers.push_back({program_->name(), program_, nullptr, &program_->listing().types()});
  for (ArchiveDocument* a : archives_.archives()) managers.push_back({a->name(), nullptr, a, &a->types()});
  (void)std::ranges::stable_partition(managers, [&](const Manager& m) {
    return (it.program != nullptr && m.program == it.program) || (it.archive != nullptr && m.archive == it.archive);
  });
  const DataTypeRecord* own = it.types->find(it.id);
  Pick k;
  k.title = tr("Compare %1 with which type?").arg(own != nullptr ? qs(own->name) : qs(it.path));
  k.placeholder = tr("Type a name or a path");
  k.what = tr("type(s)");
  k.code = true;
  // Each row's manager and type.
  std::vector<std::pair<std::size_t, std::int64_t>> rows;
  for (std::size_t i = 0; i < managers.size(); ++i) {
    for (const DataTypeRecord* t : managers[i].types->listed()) {
      const ui::Kind kind = t->kind == TypeKind::Composite ? ui::Kind::Struct : t->kind == TypeKind::Enum ? ui::Kind::Enum : ui::Kind::Type;
      // A pointer's or an array's name is made from what it's of.
      k.rows.push_back({qs(t->name.empty() ? managers[i].types->name(t->id) : t->name), qs(managers[i].types->path(t->id)), managers[i].name, kind});
      rows.emplace_back(i, t->id);
    }
  }
  const std::optional<int> chosen = ui::pick(this, k);
  if (!chosen || *chosen < 0 || *chosen >= static_cast<int>(rows.size())) return;
  const auto& [at, id] = rows[static_cast<std::size_t>(*chosen)];
  const Manager& other = managers[at];
  Q_EMIT compare_requested(it.program, it.archive, it.id, other.program, other.archive, id);
}

void DataTypesPanel::compare_with_source() {
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  const auto archive_id = source_of(it);
  if (!archive_id) return;
  ArchiveDocument* source = open_archive(*archive_id);
  if (source == nullptr) return;
  const edit::SyncIndex index(source->types());
  const DataTypeRecord* there = index.type_of(*it.types->find(it.id));
  if (there == nullptr) return notify(this, tr("%1 no longer has %2").arg(source->name(), qs(it.types->find(it.id)->name)), Tone::Warning);
  Q_EMIT compare_requested(it.program, it.archive, it.id, nullptr, source, there->id);
}

}  // namespace geryon::ui

namespace geryon::ui {

void DataTypesPanel::add_sync_actions(ItemMenu& menu, const DataTypesModel::Item& it) {
  if (it.types == nullptr || (it.program == nullptr && it.archive == nullptr)) return;
  if (it.kind == DataTypesModel::NodeKind::Root) {
    // One Sync With entry for each source archive (Ghidra's five submenus), and Update Source
    // Archive Names where an open one's name has changed.
    const auto sources = sources_of(*it.types);
    bool stale = false;
    if (!sources.empty()) {
      ItemMenu* sync = menu.addMenu(icon("refresh-cw"), tr("Sync With"));
      for (const auto& [name, id] : sources) {
        ArchiveDocument* open = open_archive(id);
        stale = stale || (open != nullptr && open->name().toStdString() != name);
        sync->addAction(open != nullptr ? qs(name) + QStringLiteral("…") : tr("%1 (not open)…").arg(qs(name)), this, [this, it, id] { open_sync(it, id); });
      }
    }
    if (stale) menu.addAction(tr("Update Source Archive Names"), this, [this, it] { update_source_names(it); });
    return;
  }
  if (it.kind != DataTypesModel::NodeKind::Type) return;
  // Ghidra's "Sync" group, each shown where it can be done.
  if (const auto archive_id = source_of(it)) {
    const DataTypeRecord* t = it.types->find(it.id);
    const DataTypesModel::Sync state = model_->sync_of(*it.types, *t);
    const bool one = view_->selectionModel()->selectedRows().size() <= 1;
    const QString name = qs(it.types->source_archives().at(*archive_id).name);
    using S = DataTypesModel::Sync;
    if (one && (state == S::Commit || state == S::Conflict || state == S::Orphan)) menu.addAction(tr("Commit To Archive"), this, &DataTypesPanel::commit_selected);
    if (one && (state == S::Update || state == S::Conflict)) menu.addAction(tr("Update From Archive"), this, &DataTypesPanel::update_selected);
    if (one && (state == S::Commit || state == S::Conflict)) menu.addAction(tr("Revert Changes"), this, &DataTypesPanel::revert_selected);
    menu.addAction(tr("Disassociate From Archive"), this, &DataTypesPanel::disassociate_selected);
    menu.addAction(icon("refresh-cw"), tr("Sync With %1…").arg(name), this, [this, it, id = *archive_id] { open_sync(it, id, it.id); });
    if (open_archive(*archive_id) != nullptr) menu.addAction(tr("Compare with Source"), this, &DataTypesPanel::compare_with_source);
  } else if (it.program != nullptr && it.source != DataTypesModel::SourceKind::BuiltIn) {
    menu.addAction(tr("Associate With Archive…"), this, &DataTypesPanel::associate_selected);
  }
  menu.addAction(tr("Compare…"), this, &DataTypesPanel::compare_selected);
}

}  // namespace geryon::ui
