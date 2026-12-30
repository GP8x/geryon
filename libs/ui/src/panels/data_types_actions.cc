// The Data Types panel's type operations: New, rename, Delete saying what uses a type,
// Show Base Type, Find Uses, Replace and favorites. Each change is a ChangeSet op.
#include <QApplication>
#include <QClipboard>
#include <QGuiApplication>
#include <QPointer>
#include <QRegularExpression>
#include <QDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QStringListModel>
#include <QTimer>
#include <QTreeView>
#include <algorithm>
#include <cstdio>
#include <map>
#include <set>

#include "geryon/edit/editor.hh"
#include "geryon/changeset/changeset.hh"
#include "geryon/compat/compat.hh"
#include "geryon/lang/language.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/settings.hh"
#include "type_editor/settings_dialog.hh"
#include "type_editor/typedef_dialog.hh"
#include "geryon/program/program.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/archive_registry.hh"
#include "geryon/ui/data_types_panel.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/native_import_dialog.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/set_language_dialog.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

using program::DataTypeManager;
using program::DataTypeRecord;
using program::TypeKind;

QString qs(const std::string& s) { return QString::fromStdString(s); }

/// A wait cursor while the work is done on this thread.
struct Busy {
  Busy() { QApplication::setOverrideCursor(Qt::WaitCursor); }
  ~Busy() { QApplication::restoreOverrideCursor(); }
  Busy(const Busy&) = delete;
  Busy& operator=(const Busy&) = delete;
};

/// Why two types can't be merged at one place, in plain words.
QString plain_conflict(const QString& raw) {
  static const QRegularExpression kAt(QStringLiteral("offset (\\d+)"));
  const QString at = kAt.match(raw).captured(1);
  if (at.isEmpty()) return raw;
  if (raw.contains(QLatin1String("Incompatible datatype already defined"))) return QObject::tr("At offset %1 each has a field of another type").arg(at);
  if (raw.contains(QLatin1String("Existing component"))) return QObject::tr("At offset %1 a field of the one is inside one of the other's").arg(at);
  if (raw.contains(QLatin1String("Not enough undefined bytes"))) return QObject::tr("At offset %1 there's no room for the other's field").arg(at);
  if (raw.contains(QLatin1String("Conflicting bit field"))) return QObject::tr("At offset %1 each has another bit field").arg(at);
  if (raw.contains(QLatin1String("no component at offset"))) return QObject::tr("At offset %1 a bit field is past the other's end").arg(at);
  return raw;
}

/// One ChangeSet of these items, its step named `label`.
Result<changeset::ChangeSet> changes_of(const QString& label, const QJsonArray& items) {
  const QJsonObject set{{QStringLiteral("changeset"), 1}, {QStringLiteral("label"), label}, {QStringLiteral("items"), items}};
  return changeset::from_json(QJsonDocument(set).toJson(QJsonDocument::Compact).toStdString());
}

std::string join(const std::string& category, const std::string& name) { return (category == "/" ? std::string() : category) + "/" + name; }

/// DataTypeManagerDB.getUniqueName: the name, else its base with the next free "_N".
std::string unique_type_name(const DataTypeManager& types, const std::string& category, std::string base) {
  std::string name = base;
  long number = 0;
  if (const auto underscore = base.rfind('_'); underscore != std::string::npos && underscore > 0) {
    const std::string digits = base.substr(underscore + 1);
    if (!digits.empty() && digits.size() <= 9 && std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; })) {
      number = std::stol(digits);
      base = base.substr(0, underscore);
    }
  }
  while (types.listed_named(join(category, name)) != nullptr) name = base + "_" + std::to_string(++number);
  return name;
}

/// CreateCategoryAction.getUniqueCategoryName: "New Category", then "New Category1" and on.
std::string unique_category_name(const DataTypeManager& types, const std::string& category) {
  const auto paths = types.category_paths();
  const auto taken = [&](const std::string& name) { return std::ranges::find(paths, join(category, name)) != paths.end(); };
  std::string name = "New Category";
  for (int i = 1; taken(name); ++i) name = "New Category" + std::to_string(i);
  return name;
}

/// The types `going` bring with them when they go (their pointers, arrays and typedefs, theirs in
/// turn), themselves among them.
std::set<std::int64_t> family_of(const DataTypeManager& types, std::set<std::int64_t> going) {
  std::set<std::int64_t> family = std::move(going);
  for (bool grew = true; grew;) {
    grew = false;
    for (const DataTypeRecord& t : types.all()) {
      if ((t.kind == TypeKind::Pointer || t.kind == TypeKind::Array || t.kind == TypeKind::Typedef) && family.contains(t.target) &&
          family.insert(t.id).second) {
        grew = true;
      }
    }
  }
  return family;
}

/// The types in the category at `path` and in the categories under it: what deleting it takes.
std::set<std::int64_t> types_under(const DataTypeManager& types, const std::string& path) {
  const std::string inside = path == "/" ? path : path + "/";
  std::set<std::int64_t> under;
  for (const DataTypeRecord& t : types.all()) {
    const std::string category = types.type_category(t.id);
    if (category == path || category.starts_with(inside)) under.insert(t.id);
  }
  return under;
}

bool names_type(const DataTypeManager& types, std::int64_t used, const std::set<std::int64_t>& family) {
  if (family.contains(used)) return true;
  if (const auto bits = types.bitfield(used); bits && bits->base) return family.contains(*bits->base);
  return false;
}

bool var_names(const program::VarType& v, const std::set<std::int64_t>& family) {
  if (v.kind == program::VarType::Kind::Stored) return family.contains(v.id);
  if (v.kind == program::VarType::Kind::Pointer && v.target != nullptr) return var_names(*v.target, family);
  return false;
}

/// A type as messages name it: by its name, by its path where another type has that name.
QString shown_name(const DataTypeManager& types, std::int64_t id) {
  const std::string name = types.name(id);
  return types.named_like(name).size() > 1 ? qs(types.path(id)) : qs(name);
}

/// A type's or category's own name.
QString item_name(const DataTypesModel::Item& it) {
  if (it.kind == DataTypesModel::NodeKind::Type && it.types != nullptr) return qs(it.types->name(it.id));
  return qs(it.path.substr(it.path.rfind('/') + 1));
}

/// "3 types", "2 categories" or "5 types and categories".
QString counted(int types, int categories) {
  if (categories == 0) return QObject::tr("%n type(s)", nullptr, static_cast<int>(types));
  if (types == 0) return QObject::tr("%n categor(ies)", nullptr, static_cast<int>(categories));
  return QObject::tr("%1 types and categories").arg(types + categories);
}

/// A toast's Undo of the step just made in the archive or program `at` is in.
std::function<void()> undo_in(QWidget* where, const DataTypesModel::Item& at) {
  if (at.archive != nullptr) return ui::undo_last(where, at.archive);
  if (at.program != nullptr) return ui::undo_last(where, at.program);
  return {};
}

/// Says why the archive or program can't be changed now, as a warning; an archive file that can
/// be opened for editing offers to open it.
void say_unchangeable(DataTypesPanel* panel, ArchiveDocument* archive, ProgramDocument* program) {
  QString name;
  QString why;
  if (archive != nullptr) {
    if (archive->kind() == ArchiveDocument::Kind::File && archive->read_only_reason().isEmpty()) {
      Note note;
      note.action = QObject::tr("Open for editing");
      note.act = [self = QPointer<DataTypesPanel>(panel), held = QPointer<ArchiveDocument>(archive)] {
        if (self != nullptr && held != nullptr) self->set_editing(held.data(), true);
      };
      ui::notify(panel, QObject::tr("%1 isn't open for editing").arg(archive->name()), Tone::Warning, std::move(note));
      return;
    }
    name = archive->name();
    why = archive->read_only_reason();
  } else if (program != nullptr) {
    name = program->name();
    why = program->read_only_reason();
  } else {
    return;
  }
  ui::notify(panel, why.isEmpty() ? QObject::tr("%1 can't be changed").arg(name) : QObject::tr("%1 can't be changed: %2").arg(name, why), Tone::Warning);
}

/// What `text` names in the archive or program `at` is in, read as the type ops read it; none
/// while its editor can't be had (the op says why then).
std::optional<Result<edit::TypeSpec>> type_named(const DataTypesModel::Item& at, const QString& text) {
  edit::Editor* editor = nullptr;
  if (at.archive != nullptr) {
    editor = &at.archive->editor();
  } else if (at.program != nullptr) {
    if (auto got = at.program->editor(); got) editor = *got;
  }
  if (editor == nullptr) return std::nullopt;
  return editor->parse_type(text.trimmed().toStdString());
}

/// Opens the tree's field on `at` again holding `text`, with why it was refused under it in red
/// until the text is edited or the field closes. False where the field can't be opened.
bool edit_again(QTreeView* view, const QModelIndex& at, const QString& text, const QString& why) {
  if (!at.isValid()) return false;
  view->setCurrentIndex(at);
  view->edit(at);
  auto* field = qobject_cast<QLineEdit*>(view->indexWidget(at));
  if (field == nullptr) return false;
  field->setText(text);
  field->selectAll();
  auto* note = new QLabel(why, view->viewport());
  note->setProperty("error", true);
  note->setAutoFillBackground(true);
  note->setMargin(2);
  note->adjustSize();
  const QRect cell = view->visualRect(at);
  note->move(cell.left(), cell.bottom() + 1);
  note->show();
  note->raise();
  QObject::connect(field, &QLineEdit::textEdited, note, &QObject::deleteLater);
  QObject::connect(field, &QObject::destroyed, note, &QObject::deleteLater);
  return true;
}

/// Ghidra's ask to save an archive's changes before its architecture changes, so the saved file
/// keeps the way back: false if they aren't saved.
bool saved_before_architecture(DataTypesPanel* panel, ArchiveDocument* archive, bool clearing) {
  if (!archive->unsaved()) return true;
  Ask a;
  a.title = clearing ? QObject::tr("Save %1 before clearing its architecture?").arg(archive->name())
                     : QObject::tr("Save %1 before changing its architecture?").arg(archive->name());
  a.body = QObject::tr("The change needs what's there saved first, so the saved file keeps the way back.");
  a.accept = QObject::tr("Save and continue");
  if (!ui::ask(panel, a).accepted()) return false;
  panel->save_archive(archive);
  return !archive->unsaved();
}

}  // namespace

Result<void> DataTypesPanel::apply(const DataTypesModel::Item& at, const changeset::ChangeSet& changes) {
  if (at.archive != nullptr) {
    auto r = at.archive->apply(changes);
    if (!r) return std::unexpected(r.error());
    return {};
  }
  if (at.program != nullptr) {
    if (auto r = at.program->apply_changeset(changes); !r) return r;
    // The program's tree is read again now, not once its edits settle: what's next selects in it.
    program_edited_->stop();
    model_->refresh_program();
    return {};
  }
  return fail(Errc::PermissionDenied, "built-in types can't be changed");
}

QModelIndex DataTypesPanel::new_row() const {
  const QModelIndex at = view_->currentIndex();
  if (at.isValid() && model_->modifiable(at)) return at;
  for (int r = 0; r < model_->rowCount(); ++r) {
    const QModelIndex root = model_->index(r, 0);
    if (model_->item(root).program != nullptr && model_->modifiable(root)) return root;
  }
  return {};
}

std::pair<DataTypesModel::Item, std::string> DataTypesPanel::new_place() const {
  const QModelIndex at = new_row();
  DataTypesModel::Item it = model_->item(at);
  std::string category = "/";
  if (it.kind == DataTypesModel::NodeKind::Category) {
    category = it.path;
  } else if (it.kind == DataTypesModel::NodeKind::Type && it.types != nullptr) {
    category = it.types->type_category(it.id);
  }
  return {std::move(it), category};
}

void DataTypesPanel::start_rename(const QString& root, const std::string& path) {
  if (!select(root, path)) return;
  view_->setFocus();
  view_->edit(view_->currentIndex());
}

void DataTypesPanel::make_new(const char* what, const std::function<std::string(const DataTypesModel::Item&, const std::string&)>& path_of) {
  const QModelIndex at = new_row();
  if (!at.isValid()) return;
  auto [it, category] = new_place();
  if (it.types == nullptr) return;
  const std::string path = path_of(it, category);
  QJsonObject item;
  const std::string kind = what;
  if (kind == "category") {
    item = {{QStringLiteral("op"), QStringLiteral("category_create")}, {QStringLiteral("path"), qs(path)}};
  } else {
    item = {{QStringLiteral("op"), QStringLiteral("type_define")}, {QStringLiteral("kind"), qs(kind)}, {QStringLiteral("path"), qs(path)}};
    if (kind == "struct" || kind == "union") item.insert(QStringLiteral("members"), QJsonArray());
    if (kind == "enum") {
      // EnumDataType(name, 1), as the editor makes a new one.
      item.insert(QStringLiteral("length"), 1);
      item.insert(QStringLiteral("values"), QJsonArray());
    }
    if (kind == "function") item.insert(QStringLiteral("type"), QStringLiteral("void"));
  }
  const QString root = model_->data([&] {
    QModelIndex up = at;
    while (up.parent().isValid()) up = up.parent();
    return up;
  }(), DataTypesModel::SourceRole).toString();
  // The root's name where it goes in the root category.
  const QString where = category == "/" ? root : qs(category);
  const auto not_made = [&](const Error& error) {
    ui::notify_error(this, kind == "category" ? tr("Couldn't create a category in %1: %2").arg(where, qs(error.message))
                                              : tr("Couldn't create a type in %1: %2").arg(where, qs(error.message)));
  };
  auto changes = changes_of(tr("Create %1").arg(qs(path)), {item});
  if (!changes) return not_made(changes.error());
  if (auto r = apply(it, *changes); !r) return not_made(r.error());
  // Selected, ready to name, as Ghidra starts editing it: wherever it was asked for.
  Q_EMIT show_wanted();
  start_rename(root, path);
}

void DataTypesPanel::new_category() {
  make_new("category", [](const DataTypesModel::Item& it, const std::string& category) { return join(category, unique_category_name(*it.types, category)); });
}

void DataTypesPanel::new_structure() {
  // An editor of a new structure, made only when it applies.
  const QModelIndex at = new_row();
  if (!at.isValid()) return;
  auto [it, category] = new_place();
  if (it.types == nullptr) return;
  Q_EMIT new_type_requested(it.program, it.archive, QStringLiteral("struct"), qs(category));
}

void DataTypesPanel::new_union() {
  const QModelIndex at = new_row();
  if (!at.isValid()) return;
  auto [it, category] = new_place();
  if (it.types == nullptr) return;
  Q_EMIT new_type_requested(it.program, it.archive, QStringLiteral("union"), qs(category));
}

bool DataTypesPanel::edit_selected() {
  // EditAction: a structure, union or enum of the program or an archive opens in its editor, a
  // function definition in Edit Function Signature.
  const QModelIndex at = view_->currentIndex();
  const DataTypesModel::Item it = model_->item(at);
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr) return false;
  if (it.archive == nullptr && it.program == nullptr) return false;
  const program::DataTypeRecord* t = it.types->find(it.id);
  if (t == nullptr || (t->kind != program::TypeKind::Composite && t->kind != program::TypeKind::Enum && t->kind != program::TypeKind::FunctionDef &&
                       t->kind != program::TypeKind::Typedef)) {
    return false;
  }
  Q_EMIT edit_type_requested(it.program, it.archive, it.id);
  return true;
}

std::vector<program::SettingDefinition> DataTypesPanel::default_settings_definitions() const {
  // isDefaultDataTypeSettingsAllowed: one type of a program or an archive (not BuiltInTypes); a
  // program's take all its settings, an archive's only its TypeDef ones, a built-in's none there.
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr || (it.program == nullptr && it.archive == nullptr)) return {};
  const program::DataTypeRecord* t = it.types->find(it.id);
  if (t == nullptr) return {};
  if (it.program != nullptr) return program::settings_definitions(*it.types, it.id);
  if (t->kind == program::TypeKind::Builtin) return {};
  return program::typedef_settings_definitions(*it.types, it.id);
}

void DataTypesPanel::default_settings() {
  // editDefaultDataTypeSettings: DataTypeSettingsDialog on the type's defaults, as every settings
  // dialog has it: a row a setting, where its value comes from, only what's changed written.
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  const std::vector<program::SettingDefinition> defs = default_settings_definitions();
  if (defs.empty()) {
    const bool type = it.kind == DataTypesModel::NodeKind::Type && it.types != nullptr;
    notify_refusal(this, type ? tr("%1 has no settings to set here").arg(qs(it.types->name(it.id))) : tr("Choose a data type first"));
    return;
  }
  if ((it.archive != nullptr && !it.archive->editable()) || (it.program != nullptr && !it.program->read_only_reason().isEmpty())) {
    say_unchangeable(this, it.archive, it.program);
    return;
  }
  const program::DataSettings settings = it.program != nullptr ? it.program->listing().data_settings() : program::DataSettings::of_types(*it.types);
  std::vector<SettingsDialog::Row> rows = SettingsDialog::rows_for(*it.types, settings, defs, program::DataSettings::Level::Type, {}, 0, it.id);
  // getSettingsBaseType: the name of what an array (or a typedef of one) holds.
  std::int64_t base = it.id;
  for (int depth = 0; depth < 64; ++depth) {
    const program::DataTypeRecord* r = it.types->find(it.types->typedef_base(base));
    if (r == nullptr || r->kind != program::TypeKind::Array) break;
    base = r->target;
  }
  const QString title = tr("Default %1 Settings").arg(qs(it.types->name(base)));
  SettingsDialog dialog(tr("Default settings of %1").arg(qs(it.types->name(base))), std::move(rows), this);
  if (dialog.exec() != QDialog::Accepted) return;
  QJsonArray items;
  for (const SettingsDialog::Edit& e : dialog.edits()) {
    QJsonObject item{{QStringLiteral("op"), QStringLiteral("type_setting")}, {QStringLiteral("type"), qs(it.path)}, {QStringLiteral("name"), qs(e.key)}};
    if (e.value) {
      if (const auto* n = std::get_if<std::int64_t>(&*e.value)) {
        item.insert(QStringLiteral("value"), static_cast<qint64>(*n));
      } else {
        item.insert(QStringLiteral("value"), qs(std::get<std::string>(*e.value)));
      }
    }
    items.append(item);
  }
  if (items.isEmpty()) return;
  const auto not_changed = [&](const Error& error) {
    ui::notify_error(this, tr("Couldn't change the default settings of %1: %2").arg(shown_name(*it.types, it.id), qs(error.message)));
  };
  auto changes = changes_of(title, items);
  if (!changes) return not_changed(changes.error());
  if (auto r = apply(it, *changes); !r) return not_changed(r.error());
}

void DataTypesPanel::new_enum() {
  // An editor of a new enum, made only when it applies.
  const QModelIndex at = new_row();
  if (!at.isValid()) return;
  auto [it, category] = new_place();
  if (it.types == nullptr) return;
  Q_EMIT new_type_requested(it.program, it.archive, QStringLiteral("enum"), qs(category));
}

void DataTypesPanel::new_function_definition() {
  // Edit Function Signature of a new definition, made only on OK.
  const QModelIndex at = new_row();
  if (!at.isValid()) return;
  auto [it, category] = new_place();
  if (it.types == nullptr) return;
  Q_EMIT new_type_requested(it.program, it.archive, QStringLiteral("function"), qs(category));
}

void DataTypesPanel::new_pointer() {
  // CreatePointerAction: a pointer to the selected type, in that type's category.
  const QModelIndex at = view_->currentIndex();
  const DataTypesModel::Item it = model_->item(at);
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr || !model_->data(at, Qt::DisplayRole).isValid()) return;
  if (it.archive == nullptr && it.program == nullptr) return;
  if (it.archive != nullptr && !it.archive->editable()) return;
  if (it.program != nullptr && !it.program->read_only_reason().isEmpty()) return;
  const QJsonArray items{QJsonObject{{QStringLiteral("op"), QStringLiteral("type_resolve")}, {QStringLiteral("type"), qs(it.path + " *")}}};
  QModelIndex root = at;
  while (root.parent().isValid()) root = root.parent();
  const QString source = model_->data(root, DataTypesModel::SourceRole).toString();
  const auto not_made = [&](const Error& error) {
    ui::notify_error(this, tr("Couldn't make a pointer to %1: %2").arg(shown_name(*it.types, it.id), qs(error.message)));
  };
  auto changes = changes_of(tr("Create Pointer %1").arg(qs(it.types->name(it.id))), items);
  if (!changes) return not_made(changes.error());
  if (auto r = apply(it, *changes); !r) return not_made(r.error());
  if ((model_->filter().kinds & TypeFilter::Pointers) == 0) {
    Q_EMIT message(tr("Made %1 *, which the Pointers chip hides").arg(qs(it.path)));
    return;
  }
  select(source, it.path + " *");
}

void DataTypesPanel::new_typedef() {
  // CreateTypeDefAction: a typedef on the selected type, named "<name>Typedef" made unique, in its
  // category.
  const QModelIndex at = view_->currentIndex();
  const DataTypesModel::Item it = model_->item(at);
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr) return;
  if ((it.archive != nullptr && !it.archive->editable()) || (it.program != nullptr && !it.program->read_only_reason().isEmpty())) return;
  if (it.archive == nullptr && it.program == nullptr) return;
  const std::string category = it.types->type_category(it.id);
  std::string base = it.types->name(it.id);
  // getBaseName: a name without its decorations.
  base.erase(std::remove_if(base.begin(), base.end(), [](char c) { return c == '*' || c == ' ' || c == '[' || c == ']'; }), base.end());
  const std::string path = join(category, unique_type_name(*it.types, category, base + "Typedef"));
  const QJsonArray items{QJsonObject{{QStringLiteral("op"), QStringLiteral("type_define")},
                                     {QStringLiteral("kind"), QStringLiteral("typedef")},
                                     {QStringLiteral("path"), qs(path)},
                                     {QStringLiteral("type"), qs(it.path)}}};
  // The root's name now: the edit may build the tree again, and `at` with it.
  QModelIndex root = at;
  while (root.parent().isValid()) root = root.parent();
  const QString source = model_->data(root, DataTypesModel::SourceRole).toString();
  const auto not_made = [&](const Error& error) {
    ui::notify_error(this, tr("Couldn't make a typedef on %1: %2").arg(shown_name(*it.types, it.id), qs(error.message)));
  };
  auto changes = changes_of(tr("Create Typedef %1").arg(qs(path)), items);
  if (!changes) return not_made(changes.error());
  if (auto r = apply(it, *changes); !r) return not_made(r.error());
  start_rename(source, path);
}

void DataTypesPanel::new_typedef_dialog(QString name, QString base) {
  const QModelIndex at = new_row();
  if (!at.isValid()) return;
  auto [it, category] = new_place();
  if (it.types == nullptr || (it.archive == nullptr && it.program == nullptr)) return;
  QModelIndex root = at;
  while (root.parent().isValid()) root = root.parent();
  const QString source = model_->data(root, DataTypesModel::SourceRole).toString();
  if (name.isEmpty()) {
    Q_EMIT new_type_requested(it.program, it.archive, QStringLiteral("typedef"), qs(category));
    return;
  }
  const std::string path = join(category, name.toStdString());
  const QJsonArray items{QJsonObject{{QStringLiteral("op"), QStringLiteral("type_define")},
                                     {QStringLiteral("kind"), QStringLiteral("typedef")},
                                     {QStringLiteral("path"), qs(path)},
                                     {QStringLiteral("type"), base}}};
  const auto not_made = [&](const Error& error) { ui::notify_error(this, tr("Couldn't make the typedef %1: %2").arg(name, qs(error.message))); };
  auto changes = changes_of(tr("Create Typedef %1").arg(qs(path)), items);
  if (!changes) return not_made(changes.error());
  if (auto r = apply(it, *changes); !r) return not_made(r.error());
  (void)select(source, path);
}

QString DataTypesPanel::merge_selected(QString from, bool confirm) {
  // isEnabledForContext: one of a program's enums, unions or structures, at the row.
  const QModelIndex at = view_->currentIndex();
  const DataTypesModel::Item it = model_->item(at);
  if (it.kind != DataTypesModel::NodeKind::Type || it.program == nullptr || it.types == nullptr) return tr("Merge works on one of a program's types");
  const program::DataTypeRecord* to = it.types->find(it.id);
  if (to == nullptr || (to->kind != program::TypeKind::Composite && to->kind != program::TypeKind::Enum)) return tr("Merge works on an enum, a union or a structure");
  if (!it.program->read_only_reason().isEmpty()) return it.program->read_only_reason();
  const auto same_kind = [&](const program::DataTypeRecord& r) { return r.id != to->id && r.kind == to->kind && (r.kind == program::TypeKind::Enum || r.is_union == to->is_union); };
  const QString kind = to->kind == program::TypeKind::Enum ? tr("enum") : to->is_union ? tr("union") : tr("structure");
  auto editor = it.program->editor();
  if (!editor) return qs(editor.error().message);
  if (from.isEmpty()) {
    // A picker: the chosen one's conflicts and warnings under the list, Merge waiting while
    // there are conflicts.
    std::vector<const program::DataTypeRecord*> candidates;
    for (const program::DataTypeRecord* r : it.types->listed()) {
      if (same_kind(*r)) candidates.push_back(r);
    }
    if (candidates.empty()) return tr("The program has no other %1 to merge from").arg(kind);
    // Why each can't be merged, in plain words, where there's something in the way. Of very many
    // types, only of the one chosen.
    constexpr std::size_t kMostJudged = 500;
    const auto conflicts_with = [&](const program::DataTypeRecord& r) {
      auto seen = (*editor)->preview_type_merge(to->id, r.id, true);
      if (!seen) return QStringList{plain_conflict(qs(seen.error().message))};
      QStringList lines;
      for (const std::string& c : seen->conflicts) lines << plain_conflict(qs(c));
      return lines;
    };
    std::map<std::int64_t, QStringList> in_the_way;
    if (candidates.size() <= kMostJudged) {
      Busy busy;
      for (const program::DataTypeRecord* r : candidates) in_the_way.emplace(r->id, conflicts_with(*r));
      std::ranges::stable_partition(candidates, [&](const program::DataTypeRecord* r) { return in_the_way.at(r->id).isEmpty(); });
    }
    Picker k;
    k.title = tr("Merge which %1 into %2?").arg(kind, qs(to->name));
    k.body = tr("The one chosen is replaced by <b>%1</b> wherever it's used.").arg(qs(to->name).toHtmlEscaped());
    k.icon = "merge";
    k.columns = {{tr("Name"), true}, {tr("Category"), true}, {tr("Size")}, {to->kind == program::TypeKind::Enum ? tr("Values") : tr("Fields")}, {tr("In the way")}};
    k.accept = tr("Merge");
    k.current = -1;
    k.note = tr("Choose the %1 to merge into %2.").arg(kind, qs(to->name).toHtmlEscaped());
    for (const program::DataTypeRecord* r : candidates) {
      const std::string path = it.types->path(r->id);
      const auto slash = path.rfind('/');
      PickerRow row;
      row.cells = {qs(r->name), qs(slash == std::string::npos || slash == 0 ? std::string("/") : path.substr(0, slash)), QString::number(it.types->length(r->id)),
                   QString::number(r->kind == program::TypeKind::Enum ? static_cast<int>(r->values.size()) : static_cast<int>(r->components.size()))};
      QString why;
      if (const auto it = in_the_way.find(r->id); it != in_the_way.end() && !it->second.isEmpty()) {
        why = it->second.size() == 1 ? it->second.front() : tr("%1, and %2 more").arg(it->second.front()).arg(it->second.size() - 1);
        row.fits = false;
      }
      row.cells << why;
      k.rows.push_back(std::move(row));
    }
    k.live = [&](int row, int) {
      PickerLive said;
      const program::DataTypeRecord& r = *candidates[static_cast<std::size_t>(row)];
      const auto known = in_the_way.find(r.id);
      QStringList lines = known != in_the_way.end() ? known->second : conflicts_with(r);
      if (!lines.isEmpty()) {
        for (QString& line : lines) line = line.toHtmlEscaped();
        said.note = tr("<b>%n conflict(s)</b>: change one of the two in the type editor first.", nullptr, static_cast<int>(lines.size())) + QStringLiteral("<br>") +
                    lines.join(QStringLiteral("<br>"));
        said.hold = true;
        return said;
      }
      if (auto seen = (*editor)->preview_type_merge(to->id, r.id, true)) {
        for (const std::string& w : seen->warnings) lines << qs(w).toHtmlEscaped();
      }
      said.note = lines.isEmpty() ? tr("No conflicts; undo takes it back.")
                                  : tr("%n warning(s):", nullptr, static_cast<int>(lines.size())) + QStringLiteral("<br>") + lines.join(QStringLiteral("<br>"));
      return said;
    };
    const std::optional<PickedRow> picked = pick_in_dialog(this, k);
    if (!picked) return {};
    from = qs(it.types->path(candidates[static_cast<std::size_t>(picked->row)]->id));
  }
  const program::DataTypeRecord* source = it.types->listed_named(from.toStdString());
  if (source == nullptr) return tr("No data type %1 in the program").arg(from);
  // What it would be, every conflict found, before anything changes.
  auto preview = (*editor)->preview_type_merge(to->id, source->id, true);
  if (!preview) return qs(preview.error().message);
  if (!preview->conflicts.empty()) {
    QStringList lines;
    for (const std::string& c : preview->conflicts) lines << qs(c);
    const QString text = tr("%1 and %2 can't be merged:\n%3\n\nChange one of them in the type editor first.").arg(qs(to->name), qs(source->name), lines.join(QLatin1Char('\n')));
    if (!confirm) return text;
    // Said here, once: the caller has nothing more to say.
    Ask a;
    a.kind = AskKind::Error;
    a.title = tr("Couldn't merge %1 into %2").arg(qs(source->name), qs(to->name));
    QStringList shown;
    for (const QString& line : lines) shown << line.toHtmlEscaped();
    // One or two under the title, more under Details.
    a.body = (lines.size() <= 2 ? shown.join(QStringLiteral("<br>")) : tr("%1 conflicts, listed under Details.").arg(lines.size())) + QStringLiteral("<br>") +
             tr("Change one of them in the type editor first.");
    if (lines.size() > 2) a.details = lines.join(QLatin1Char('\n'));
    a.accept = tr("Edit %1").arg(qs(to->name));
    a.cancel = tr("Close");
    a.width = AskWidth::Medium;
    const std::int64_t to_id = to->id;
    if (ui::ask(this, a).accepted()) Q_EMIT edit_type_requested(it.program, it.archive, to_id);
    return {};
  }
  const QString merged = tr("Merged %1 into %2").arg(qs(source->name), qs(to->name));
  QStringList warnings;
  for (const std::string& w : preview->warnings) warnings << qs(w);
  const QJsonArray items{QJsonObject{{QStringLiteral("op"), QStringLiteral("type_merge")}, {QStringLiteral("type"), qs(it.types->path(to->id))}, {QStringLiteral("from"), from}}};
  auto changes = changes_of(tr("Merge Data Type"), items);
  if (!changes) return qs(changes.error().message);
  if (auto r = apply(it, *changes); !r) return qs(r.error().message);
  // No question first: Undo takes it back. Its warnings are kept with the toast.
  Note note;
  note.undo = ui::undo_last(this, it.program);
  if (warnings.isEmpty()) {
    ui::notify(this, merged, Tone::Success, std::move(note));
  } else {
    note.details = warnings.join(QLatin1Char('\n'));
    ui::notify(this, warnings.size() == 1 ? tr("%1, with a warning").arg(merged) : tr("%1, with %2 warnings").arg(merged, QString::number(warnings.size())), Tone::Warning,
               std::move(note));
  }
  return {};
}

void DataTypesPanel::enum_from_selection(QString name) {
  // CreateEnumFromSelectionAction: the program's enums selected, merged into one of the root category.
  std::vector<DataTypesModel::Item> enums;
  for (const QModelIndex& at : view_->selectionModel()->selectedIndexes()) {
    const DataTypesModel::Item it = model_->item(at);
    if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr || it.program == nullptr) continue;
    const program::DataTypeRecord* r = it.types->find(it.id);
    if (r == nullptr || r->kind != program::TypeKind::Enum) continue;
    if (std::ranges::none_of(enums, [&](const DataTypesModel::Item& e) { return e.id == it.id; })) enums.push_back(it);
  }
  if (enums.size() < 2) return notify_refusal(this, tr("Select two or more of the program's enums"));
  const DataTypesModel::Item& first = enums.front();
  if (!first.program->read_only_reason().isEmpty()) return;
  // getEnumName: a name no type of the root category has, checked as it's typed.
  const auto taken = [&](const QString& n) { return first.types->listed_named("/" + n.toStdString()) != nullptr; };
  if (name.isEmpty() || taken(name)) {
    Prompt p;
    p.title = tr("Create an enum of the %1 selected enums?").arg(static_cast<int>(enums.size()));
    p.hint = tr("Its values are theirs; a name taken with another value gets underscores.");
    p.placeholder = tr("Name");
    p.value = name;
    p.accept = tr("Create enum");
    p.check = [&](const QString& v) -> QString {
      if (taken(v.trimmed())) return tr("A type named %1 already exists in /").arg(v.trimmed());
      return {};
    };
    const std::optional<QString> given = ui::prompt(this, p);
    if (!given) return;
    name = given->trimmed();
  }
  // createMergedEnum: the largest size, each enum's values in turn; a name already there with the
  // same value is passed over, with another value it takes underscores and a note.
  int size = 1;
  std::vector<std::tuple<std::string, std::int64_t, std::string>> values;
  bool conflict = false;
  for (const DataTypesModel::Item& e : enums) {
    const program::DataTypeRecord* r = e.types->find(e.id);
    size = std::max(size, r->length);
    for (const auto& [value_name, value] : r->values) {
      std::string n = value_name;
      const auto same = std::ranges::find_if(values, [&](const auto& v) { return std::get<0>(v) == n; });
      if (same != values.end() && std::get<1>(*same) == value) continue;
      std::string comment;
      if (same != values.end()) {
        while (std::ranges::any_of(values, [&](const auto& v) { return std::get<0>(v) == n; })) n += "_";
        comment = "NOTE: Duplicate name with different value";
        conflict = true;
      }
      values.emplace_back(n, value, comment);
    }
  }
  QJsonArray entries;
  for (const auto& [n, v, comment] : values) {
    QJsonObject o{{QStringLiteral("name"), qs(n)}, {QStringLiteral("value"), static_cast<qint64>(v)}};
    if (!comment.empty()) o.insert(QStringLiteral("comment"), qs(comment));
    entries.append(o);
  }
  const QJsonArray items{QJsonObject{{QStringLiteral("op"), QStringLiteral("type_define")}, {QStringLiteral("kind"), QStringLiteral("enum")},
                                     {QStringLiteral("path"), QStringLiteral("/") + name}, {QStringLiteral("length"), size}, {QStringLiteral("values"), entries}}};
  const auto not_made = [&](const Error& error) { ui::notify_error(this, tr("Couldn't create the enum %1: %2").arg(name, qs(error.message))); };
  auto changes = changes_of(tr("Create New Enum Data Type"), items);
  if (!changes) return not_made(changes.error());
  if (auto r = apply(first, *changes); !r) return not_made(r.error());
  if (conflict) Q_EMIT message(tr("%1 has names that were taken with other values: underscores were added to make them its own").arg(name));
}

void DataTypesPanel::rename_selected() {
  const QModelIndex at = view_->currentIndex();
  if (at.isValid() && (model_->flags(at) & Qt::ItemIsEditable)) view_->edit(at);
}

void DataTypesPanel::rename(const QModelIndex& index, const QString& name) {
  const DataTypesModel::Item it = model_->item(index);
  QJsonObject item;
  std::string renamed;
  if (it.kind == DataTypesModel::NodeKind::Category) {
    item = {{QStringLiteral("op"), QStringLiteral("category_rename")}, {QStringLiteral("path"), qs(it.path)}, {QStringLiteral("name"), name}};
    renamed = it.path.substr(0, it.path.rfind('/')) + "/" + name.toStdString();
  } else if (it.kind == DataTypesModel::NodeKind::Type) {
    item = {{QStringLiteral("op"), QStringLiteral("type_rename")}, {QStringLiteral("type"), qs(it.path)}, {QStringLiteral("name"), name}};
    renamed = join(it.types->type_category(it.id), name.toStdString());
  } else {
    return;
  }
  QModelIndex root = index;
  while (root.parent().isValid()) root = root.parent();
  const QString root_name = model_->data(root, DataTypesModel::SourceRole).toString();
  const QString key = model_->key(index);
  // Refused: the field open again with the name as typed, and why under it.
  const auto refused = [&](const Error& error) {
    QString why = qs(error.message);
    if (name.contains(QLatin1Char('/'))) {
      why = tr("A name can't have /");
    } else if (it.types != nullptr && it.kind == DataTypesModel::NodeKind::Type && it.types->listed_named(renamed) != nullptr) {
      why = tr("A type named %1 already exists in %2").arg(name, qs(it.types->type_category(it.id)));
    } else if (it.types != nullptr && it.kind == DataTypesModel::NodeKind::Category) {
      const std::vector<std::string> paths = it.types->category_paths();
      const std::string parent = it.path.substr(0, it.path.rfind('/'));
      if (std::ranges::find(paths, renamed) != paths.end()) why = tr("A category named %1 already exists in %2").arg(name, qs(parent.empty() ? std::string("/") : parent));
    }
    if (!edit_again(view_, model_->from_key(key), name, why)) ui::notify_error(this, tr("Couldn't rename %1: %2").arg(item_name(it), why));
  };
  auto changes = changes_of(tr("Rename %1").arg(qs(it.path)), {item});
  if (!changes) return refused(changes.error());
  // The selection follows the new name through the rebuild.
  selected_ = root_name + QLatin1Char('\n') + qs(renamed);
  if (auto r = apply(it, *changes); !r) {
    selected_ = key;
    refused(r.error());
  }
}

TableRows DataTypesPanel::uses_of(const DataTypesModel::Item& at) const {
  struct Use {
    std::optional<program::Address> where;
    QString what;
    QString in;
  };
  auto uses = std::make_shared<std::vector<Use>>();
  const bool is_type = at.kind == DataTypesModel::NodeKind::Type;
  if (at.types != nullptr && (is_type || at.kind == DataTypesModel::NodeKind::Category)) {
    const DataTypeManager& types = *at.types;
    // A category's: those of every type in it, but not those its own types make of each other.
    const std::set<std::int64_t> family = family_of(types, is_type ? std::set<std::int64_t>{at.id} : types_under(types, at.path));
    for (const DataTypeRecord& t : types.all()) {
      if (family.contains(t.id)) continue;
      const QString in = qs(types.path(t.id));
      if (t.kind == TypeKind::Composite) {
        for (const program::TypeComponent& c : t.components) {
          if (names_type(types, c.type, family)) {
            uses->push_back({std::nullopt, tr("member %1 (%2)").arg(qs(c.name.value_or("field_0x" + QString::number(c.offset, 16).toStdString())), qs(types.name(c.type))), in});
          }
        }
      } else if (t.kind == TypeKind::FunctionDef) {
        if (family.contains(t.target)) uses->push_back({std::nullopt, tr("return type"), in});
        for (const program::TypeParameter& p : t.params) {
          if (family.contains(p.type)) uses->push_back({std::nullopt, tr("parameter %1").arg(qs(p.name.value_or(std::to_string(p.ordinal)))), in});
        }
      }
    }
    // A program's data of it and its functions' signatures.
    if (at.program != nullptr && at.program->loaded()) {
      const listing::ListingModel& m = at.program->listing();
      for (const auto& [address, defined] : m.defined_data()) {
        if (family.contains(defined.type)) uses->push_back({address, tr("data (%1)").arg(qs(types.name(defined.type))), {}});
      }
      for (const program::Function& f : m.functions().all()) {
        if (f.external || f.symbol == nullptr) continue;
        const QString name = qs(m.symbols().shown_name(*f.symbol));
        if (family.contains(f.return_type)) uses->push_back({f.entry, tr("return type"), name});
        for (const program::Variable& v : f.params) {
          if (var_names(v.type, family)) uses->push_back({f.entry, tr("parameter %1").arg(qs(v.name)), name});
        }
        for (const program::Variable& v : f.locals) {
          if (var_names(v.type, family)) uses->push_back({f.entry, tr("local %1").arg(qs(v.name)), name});
        }
      }
    }
  }
  const auto row = [uses](int r) -> const Use& { return (*uses)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(uses->size());
  t.columns = {
      {"location", tr("Location"), [row](int r) { return row(r).where ? qs(program::ghidra_address_string(*row(r).where)) : QString(); },
       [row](int a, int b) { return row(a).where < row(b).where; }, false, true},
      {"in", tr("In"), [row](int r) { return row(r).in; }},
      {"use", tr("Use"), [row](int r) { return row(r).what; }},
  };
  t.address = [row](int r) { return row(r).where; };
  t.stretch = "use";
  t.all_columns = true;
  return t;
}

void DataTypesPanel::delete_selected() {
  // DeleteAction: the selected types and categories, then what became of their uses. Undo takes
  // it back, so it asks first only with editing.confirm_deletes.
  std::vector<DataTypesModel::Item> items;
  for (const QModelIndex& at : view_->selectionModel()->selectedIndexes()) {
    if (!model_->modifiable(at)) continue;
    DataTypesModel::Item it = model_->item(at);
    if (it.kind == DataTypesModel::NodeKind::Type || it.kind == DataTypesModel::NodeKind::Category) items.push_back(std::move(it));
  }
  if (items.empty()) return;
  // One source at a time, as one step of its undo: what's selected in another stays, and is said.
  const std::size_t selected = items.size();
  std::erase_if(items, [&](const DataTypesModel::Item& it) { return it.archive != items.front().archive || it.program != items.front().program; });
  const int left = static_cast<int>(selected - items.size());
  // What's in a selected category goes with it: not deleted again, nor its uses counted twice.
  std::vector<std::string> inside;
  for (const DataTypesModel::Item& it : items) {
    if (it.kind == DataTypesModel::NodeKind::Category && it.path != "/") inside.push_back(it.path + "/");
  }
  std::erase_if(items, [&](const DataTypesModel::Item& it) {
    const std::string at = it.kind == DataTypesModel::NodeKind::Type && it.types != nullptr ? it.types->type_category(it.id) + "/" : it.path;
    return std::ranges::any_of(inside, [&](const std::string& c) { return at.starts_with(c); });
  });
  QStringList lines;
  QJsonArray changes_items;
  int uses = 0;
  int type_count = 0;
  int category_count = 0;
  for (const DataTypesModel::Item& it : items) {
    const bool category = it.kind == DataTypesModel::NodeKind::Category;
    if (category) {
      ++category_count;
      lines << tr("The category %1 and everything in it").arg(qs(it.path));
      changes_items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("category_delete")}, {QStringLiteral("path"), qs(it.path)}});
    } else {
      ++type_count;
      changes_items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("type_delete")}, {QStringLiteral("type"), qs(it.path)}});
    }
    // A category's are those of the types in it.
    const TableRows found = uses_of(it);
    uses += found.count;
    for (int r = 0; r < std::min(found.count, 30); ++r) {
      const QString where = found.columns[0].text(r);
      lines << QStringLiteral("%1: %2 %3 %4").arg(qs(it.path), found.columns[1].text(r), found.columns[2].text(r), where).trimmed();
    }
    if (found.count > 30) lines << tr("… and %1 more uses of %2").arg(found.count - 30).arg(qs(it.path));
  }
  const bool one = items.size() == 1;
  const bool one_category = one && category_count == 1;
  const QString what = one ? item_name(items.front()) : counted(type_count, category_count);
  if (store_.get(keys::editing_confirm_deletes)) {
    Ask a;
    if (uses == 0) {
      a.title = tr("Delete %1?").arg(what);
      a.accept = tr("Delete");
    } else {
      a.kind = AskKind::Warning;
      const QString counted_uses = tr("%n use(s)", nullptr, static_cast<int>(uses));
      a.title = one ? tr("Delete %1 and change its %2?").arg(what, counted_uses) : tr("Delete %1 and change their %2?").arg(what, counted_uses);
      a.body = one_category ? tr("They become undefined or -BAD-, and its types' pointers, arrays and typedefs go too. Undo brings them back.")
               : one        ? tr("They become undefined or -BAD-, and its pointers, arrays and typedefs go too. Undo brings them back.")
                            : tr("They become undefined or -BAD-, and their pointers, arrays and typedefs go too. Undo brings them back.");
      a.accept = tr("Delete %1").arg(what);
    }
    if (!lines.isEmpty()) {
      a.details = lines.join(QLatin1Char('\n'));
      a.width = AskWidth::Medium;
    }
    a.enter_cancels = true;
    if (!ui::ask(this, a).accepted()) return;
  }
  const auto not_deleted = [&](const Error& error) { ui::notify_error(this, tr("Couldn't delete %1: %2").arg(what, qs(error.message))); };
  auto changes = changes_of(tr("Delete"), changes_items);
  if (!changes) return not_deleted(changes.error());
  if (auto r = apply(items.front(), *changes); !r) return not_deleted(r.error());
  Note note;
  note.undo = undo_in(this, items.front());
  QString said = tr("Deleted %1").arg(what);
  if (uses > 0) {
    said = tr("Deleted %1: %2").arg(what, tr("%n use(s) became undefined", nullptr, static_cast<int>(uses)));
    note.details = lines.join(QLatin1Char('\n'));
  }
  if (left > 0) {
    said = left == 1 ? tr("%1; the one selected in another archive or program stays").arg(said)
                     : tr("%1; the %2 selected in another archive or program stay").arg(said, QString::number(left));
  }
  ui::notify(this, said, uses == 0 ? Tone::Success : Tone::Warning, std::move(note));
}

void DataTypesPanel::show_base_type() {
  // FindBaseDataTypeAction: through typedefs, pointers and arrays to what they come down to.
  const QModelIndex at = view_->currentIndex();
  const DataTypesModel::Item it = model_->item(at);
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr) return;
  std::int64_t base = it.id;
  for (int i = 0; i < 64; ++i) {
    const DataTypeRecord* t = it.types->find(base);
    if (t == nullptr || (t->kind != TypeKind::Typedef && t->kind != TypeKind::Pointer && t->kind != TypeKind::Array) || t->target < 0) break;
    base = t->target;
  }
  if (base == it.id) return notify_refusal(this, tr("%1 is its own base type").arg(qs(it.path)));
  QModelIndex root = at;
  while (root.parent().isValid()) root = root.parent();
  const std::string path = it.types->path(base);
  if (!select(model_->data(root, DataTypesModel::SourceRole).toString(), path) && !select(QStringLiteral("BuiltInTypes"), path)) {
    Q_EMIT message(tr("The base type is %1, which the filter hides").arg(qs(path)));
  }
}

void DataTypesPanel::find_uses() {
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr) return;
  TableRows rows = uses_of(it);
  const int n = rows.count;
  Q_EMIT results_ready(n == 0 ? tr("Nothing uses %1").arg(qs(it.path)) : tr("%n use(s) of %1", nullptr, n).arg(qs(it.path)), std::move(rows));
}

void DataTypesPanel::replace_selected() {
  // ReplaceDataTypeAction: every use of the selected type given another, which takes its place.
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr || !model_->modifiable(view_->currentIndex())) return;
  const QString shown = shown_name(*it.types, it.id);
  QStringList paths;
  for (const DataTypeRecord* t : it.types->listed()) {
    if (t->id != it.id) paths << qs(it.types->path(t->id));
  }
  Prompt p;
  p.title = tr("Replace %1 everywhere it's used?").arg(shown);
  p.hint = tr("Every use of %1 takes the type given here.").arg(shown);
  p.placeholder = tr("A type's path, or a built-in's name, with * and [n]");
  p.completions = paths;
  p.accept = tr("Replace");
  // Checked as it's typed: a type this source can name, and not this one.
  p.check = [&](const QString& v) -> QString {
    const auto found = type_named(it, v);
    if (!found) return {};
    if (!*found) return not_a_type(found->error(), v);
    if ((*found)->kind == edit::TypeSpec::Kind::Stored && (*found)->id == it.id) return tr("A type can't replace itself");
    return {};
  };
  const std::optional<QString> given = ui::prompt(this, p);
  if (!given || given->trimmed().isEmpty()) return;
  const QString with = given->trimmed();
  // Its uses, counted before they change.
  const int places = uses_of(it).count;
  const QJsonArray items{QJsonObject{{QStringLiteral("op"), QStringLiteral("type_replace")},
                                     {QStringLiteral("type"), qs(it.path)},
                                     {QStringLiteral("with"), with}}};
  const auto not_replaced = [&](const Error& error) { ui::notify_error(this, tr("Couldn't replace %1: %2").arg(shown, qs(error.message))); };
  auto changes = changes_of(tr("Replace %1").arg(qs(it.path)), items);
  if (!changes) return not_replaced(changes.error());
  if (auto r = apply(it, *changes); !r) return not_replaced(r.error());
  Note note;
  note.undo = undo_in(this, it);
  const QString said = places == 0   ? tr("Replaced %1 with %2: nothing used it").arg(shown, with)
                       : places == 1 ? tr("Replaced %1 with %2 in 1 place").arg(shown, with)
                                     : tr("Replaced %1 with %2 in %3 places").arg(shown, with, QString::number(places));
  ui::notify(this, said, Tone::Success, std::move(note));
}

void DataTypesPanel::toggle_favorite() {
  // SetFavoriteDataTypeAction: the selected types, all one way.
  std::vector<std::string> keys;
  bool all = true;
  for (const QModelIndex& at : view_->selectionModel()->selectedIndexes()) {
    if (model_->item(at).kind != DataTypesModel::NodeKind::Type) continue;
    QModelIndex root = at;
    while (root.parent().isValid()) root = root.parent();
    keys.push_back(model_->data(root, DataTypesModel::SourceRole).toString().toStdString() + ":" + model_->item(at).path);
    all = all && model_->favorite(at);
  }
  if (keys.empty()) return;
  settings::StringList now = store_.get(keys::data_types_favorites);
  for (const std::string& k : keys) {
    std::erase(now, k);
    if (!all) now.push_back(k);
  }
  (void)store_.set(keys::data_types_favorites.name, settings::Value(now), settings::Scope::User);
}

// --- Cut, copy and paste (DataTypeTreeCopyMoveTask) -------------------------------------------

std::string DataTypesPanel::source_name(const DataTypesModel::Item& at) {
  if (at.archive != nullptr) return "archive:" + at.archive->location().toStdString();
  if (at.program != nullptr) return "program:" + at.program->path().toStdString();
  return {};
}

const program::DataTypeManager* DataTypesPanel::source_types(const std::string& name) const {
  for (ArchiveDocument* a : archives_.archives()) {
    if (name == "archive:" + a->location().toStdString()) return &a->types();
  }
  if (program_ != nullptr && program_->loaded() && name == "program:" + program_->path().toStdString()) return &program_->listing().types();
  return nullptr;
}

void DataTypesPanel::cut_selected() {
  copy_selected();
  if (clip_.isEmpty()) return;
  clip_cut_ = true;
  model_->set_cut(clip_);
}

void DataTypesPanel::copy_selected() {
  QStringList keys;
  for (const QModelIndex& at : view_->selectionModel()->selectedIndexes()) {
    const DataTypesModel::Item it = model_->item(at);
    if (it.kind == DataTypesModel::NodeKind::Root || it.source == DataTypesModel::SourceKind::Missing) continue;
    if (!keys.contains(model_->key(at))) keys << model_->key(at);
  }
  if (keys.isEmpty()) return;
  clip_ = keys;
  clip_cut_ = false;
  model_->set_cut({});
  // The paths, for other programs too.
  QStringList paths;
  for (const QString& k : keys) paths << k.mid(k.indexOf(QLatin1Char('\n')) + 1);
  QGuiApplication::clipboard()->setText(paths.join(QLatin1Char('\n')));
}

void DataTypesPanel::clear_cut() {
  if (!clip_cut_) return;
  clip_.clear();
  clip_cut_ = false;
  model_->set_cut({});
}

void DataTypesPanel::paste() {
  if (clip_.isEmpty()) return;
  const QStringList keys = clip_;
  const bool cut = clip_cut_;
  paste_into(keys, cut, view_->currentIndex());
  // Ghidra's cut goes once it's pasted.
  if (cut) clear_cut();
}

void DataTypesPanel::paste_into(const QStringList& keys, bool cut, const QModelIndex& target) {
  const DataTypesModel::Item to = model_->item(target);
  if (to.types == nullptr || (to.archive == nullptr && to.program == nullptr)) return;
  if ((to.archive != nullptr && !to.archive->editable()) || (to.program != nullptr && !to.program->read_only_reason().isEmpty())) {
    return say_unchangeable(this, to.archive, to.program);
  }
  std::string category = "/";
  if (to.kind == DataTypesModel::NodeKind::Category) category = to.path;
  if (to.kind == DataTypesModel::NodeKind::Type) category = to.types->type_category(to.id);
  // Where it goes, as messages say it: the root's name for the root category.
  QModelIndex target_root = target;
  while (target_root.parent().isValid()) target_root = target_root.parent();
  const QString into = category == "/" ? model_->data(target_root, DataTypesModel::SourceRole).toString() : qs(category);
  // Ghidra's conflict mode, as the ops name the handlers.
  const std::string mode = store_.get(keys::data_types_conflict_mode);
  const QString handler = mode == "use_existing"            ? QStringLiteral("keep")
                          : mode == "replace_existing"      ? QStringLiteral("replace")
                          : mode == "replace_empty_structs" ? QStringLiteral("replace_empty")
                                                            : QStringLiteral("default");
  const std::string here = source_name(to);
  QJsonArray items;
  QStringList names;  // of what goes, for messages
  QStringList refused;
  for (const QString& key : keys) {
    const QModelIndex at = model_->from_key(key);
    if (!at.isValid()) continue;
    const DataTypesModel::Item it = model_->item(at);
    const bool category_item = it.kind == DataTypesModel::NodeKind::Category;
    if (it.source == DataTypesModel::SourceKind::BuiltIn) {
      // A built-in is resolved here, where built-ins go.
      names << item_name(it);
      items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("type_resolve")}, {QStringLiteral("type"), qs(it.path.substr(it.path.rfind('/') + 1))}});
      continue;
    }
    const std::string from = source_name(it);
    if (from == here && cut) {
      // A move within the manager.
      if (category_item) {
        const std::string parent = it.path.substr(0, it.path.rfind('/'));
        if ((parent.empty() ? "/" : parent) == category) continue;  // where it is
        if (category == it.path || category.starts_with(it.path + "/")) {
          refused << tr("%1 can't go into itself").arg(qs(it.path));
          continue;
        }
        names << item_name(it);
        items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("category_move")}, {QStringLiteral("path"), qs(it.path)}, {QStringLiteral("to"), qs(category)}});
      } else {
        if (it.types->type_category(it.id) == category) {
          refused << tr("%1 is in that category already").arg(qs(it.path));
          continue;
        }
        names << item_name(it);
        items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("type_move")},
                                 {QStringLiteral("type"), qs(it.path)},
                                 {QStringLiteral("category"), qs(category)},
                                 {QStringLiteral("handler"), handler}});
      }
      continue;
    }
    // A copy: within the manager, or from another (which a cut there doesn't take away).
    QJsonObject item;
    if (category_item) {
      item = {{QStringLiteral("op"), QStringLiteral("category_copy")}, {QStringLiteral("path"), qs(it.path)}, {QStringLiteral("to"), qs(category)}};
    } else {
      item = {{QStringLiteral("op"), QStringLiteral("type_copy")}, {QStringLiteral("type"), qs(it.path)}, {QStringLiteral("category"), qs(category)}};
    }
    item.insert(QStringLiteral("handler"), handler);
    if (from != here) item.insert(QStringLiteral("from"), qs(from));
    names << item_name(it);
    items.append(item);
  }
  if (!refused.isEmpty()) notify_refusal(this, refused.join(QStringLiteral("; ")));
  if (items.isEmpty()) return;
  auto changes = changes_of(cut ? tr("Move") : tr("Copy"), items);
  if (!changes) return ui::notify_error(this, tr("Couldn't paste: %1").arg(qs(changes.error().message)));
  const auto sources = [this](const std::string& name) { return source_types(name); };
  Result<void> r = fail(Errc::Internal, "");
  if (to.archive != nullptr) {
    auto applied = to.archive->apply(*changes, sources);
    r = applied ? Result<void>{} : Result<void>(std::unexpected(applied.error()));
  } else {
    r = to.program->apply_changeset(*changes, sources);
    program_edited_->stop();
    model_->refresh_program();
  }
  if (!r) {
    const QString what = names.size() == 1 ? names.front() : tr("%1 items").arg(names.size());
    ui::notify_error(this, cut ? tr("Couldn't move %1 into %2: %3").arg(what, into, qs(r.error().message))
                               : tr("Couldn't copy %1 into %2: %3").arg(what, into, qs(r.error().message)));
  }
}

// --- Find -------------------------------------------------------------------------------

namespace {

/// NumberRangeInputDialog's ranges: "4, 8:16, 0x20", each a number or a:b; none for text it can't read.
std::optional<std::vector<std::pair<std::int64_t, std::int64_t>>> number_ranges(const QString& text) {
  std::vector<std::pair<std::int64_t, std::int64_t>> out;
  const auto number = [](QString t) -> std::optional<std::int64_t> {
    t = t.trimmed();
    bool ok = false;
    const bool negative = t.startsWith(QLatin1Char('-'));
    if (negative) t = t.mid(1);
    const std::int64_t v = t.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive) ? t.mid(2).toLongLong(&ok, 16) : t.toLongLong(&ok, 10);
    if (!ok) return std::nullopt;
    return negative ? -v : v;
  };
  for (const QString& part : text.split(QLatin1Char(','), Qt::SkipEmptyParts)) {
    const QStringList ends = part.split(QLatin1Char(':'));
    if (ends.size() > 2) return std::nullopt;
    const auto low = number(ends[0]);
    const auto high = ends.size() == 2 ? number(ends[1]) : low;
    if (!low || !high) return std::nullopt;
    out.emplace_back(std::min(*low, *high), std::max(*low, *high));
  }
  if (out.empty()) return std::nullopt;
  return out;
}

bool in_ranges(const std::vector<std::pair<std::int64_t, std::int64_t>>& ranges, std::int64_t v) {
  return std::ranges::any_of(ranges, [&](const auto& r) { return v >= r.first && v <= r.second; });
}

}  // namespace

void DataTypesPanel::ask_and_find(const QString& what) {
  struct Asked {
    const char* id;
    QString title;
  };
  const Asked asks[] = {{"name", tr("What should the data types' names contain?")},
                        {"size", tr("Find data types of which sizes?")},
                        {"enum_value", tr("Find enums of which values?")},
                        {"structure_size", tr("Find structures of which sizes?")},
                        {"structure_offset", tr("Find structures with a member at which offsets?")}};
  for (const Asked& a : asks) {
    if (what != QLatin1String(a.id)) continue;
    const bool numbers = what != QLatin1String("name");
    Prompt p;
    p.title = a.title;
    p.accept = tr("Find");
    p.hint = numbers ? tr("A value, a range, or several: 4, 8:16, 0x20") : tr("Any part of a name, in capitals or not");
    if (numbers) {
      // NumberRangeInputDialog's numbers and ranges, read as they're typed.
      p.check = [](const QString& v) -> QString {
        if (!number_ranges(v)) return tr("Can't read %1 as numbers: write them as 4, 8:16, 0x20").arg(v.trimmed());
        return {};
      };
    }
    const std::optional<QString> given = ui::prompt(this, p);
    if (!given || given->trimmed().isEmpty()) return;
    const QString text = *given;
    if (!numbers) return find_by_name(text);
    if (what == QLatin1String("size")) return find_by_size(text);
    if (what == QLatin1String("enum_value")) return find_enums_by_value(text);
    if (what == QLatin1String("structure_size")) return find_structures_by_size(text);
    return find_structures_by_offset(text);
  }
}

namespace {

QString kind_name(const DataTypeRecord& t) {
  switch (t.kind) {
    case TypeKind::Composite: return t.is_union ? QObject::tr("union") : QObject::tr("structure");
    case TypeKind::Enum: return QObject::tr("enum");
    case TypeKind::Typedef: return QObject::tr("typedef");
    case TypeKind::FunctionDef: return QObject::tr("function definition");
    case TypeKind::Pointer: return QObject::tr("pointer");
    case TypeKind::Array: return QObject::tr("array");
    default: return QObject::tr("built-in");
  }
}

}  // namespace

/// The types every source holds that `match` takes, built-ins among them where `builtins`.
static std::shared_ptr<std::vector<FoundType>> find_types(const DataTypesModel& model, const std::function<bool(const DataTypeManager&, const DataTypeRecord&)>& match,
                                                      const std::function<bool(const compat::BuiltinType&, int length)>& builtins) {
  auto found = std::make_shared<std::vector<FoundType>>();
  if (builtins && model.profile() != nullptr) {
    for (const compat::BuiltinType& b : model.profile()->builtins) {
      const int length = b.length.empty() ? -1 : b.length[0];
      if (!builtins(b, length)) continue;
      const std::string category = b.category.empty() ? std::string("/") : std::string(b.category);
      found->push_back({QStringLiteral("BuiltInTypes"), (category == "/" ? std::string() : category) + "/" + std::string(b.name), QObject::tr("built-in"), length});
    }
  }
  for (const auto& [root, types] : model.managers()) {
    for (const DataTypeRecord* t : types->listed()) {
      if (match(*types, *t)) found->push_back({root, types->path(t->id), kind_name(*t), types->length(t->id)});
    }
  }
  return found;
}

void DataTypesPanel::find_by_name(const QString& text) {
  const std::string needle = text.trimmed().toLower().toStdString();
  const auto contains = [&](std::string name) {
    std::ranges::transform(name, name.begin(), [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); });
    return name.find(needle) != std::string::npos;
  };
  auto found = find_types(*model_, [&](const DataTypeManager& types, const DataTypeRecord& t) { return contains(types.name(t.id)); },
                          [&](const compat::BuiltinType& b, int) { return contains(std::string(b.name)); });
  show_found(tr("data types named like \"%1\"").arg(text.trimmed()), found);
}

void DataTypesPanel::find_by_size(const QString& text) {
  const auto ranges = number_ranges(text).value_or(std::vector<std::pair<std::int64_t, std::int64_t>>{});
  auto found = find_types(*model_, [&](const DataTypeManager& types, const DataTypeRecord& t) { return in_ranges(ranges, types.length(t.id)); },
                          [&](const compat::BuiltinType&, int length) { return in_ranges(ranges, length); });
  show_found(tr("data types of size %1").arg(text.trimmed()), found);
}

void DataTypesPanel::find_enums_by_value(const QString& text) {
  const auto ranges = number_ranges(text).value_or(std::vector<std::pair<std::int64_t, std::int64_t>>{});
  auto found = find_types(*model_, [&](const DataTypeManager&, const DataTypeRecord& t) {
    return t.kind == TypeKind::Enum && std::ranges::any_of(t.values, [&](const auto& v) { return in_ranges(ranges, v.second); });
  }, {});
  show_found(tr("enums with value %1").arg(text.trimmed()), found);
}

void DataTypesPanel::find_structures_by_size(const QString& text) {
  const auto ranges = number_ranges(text).value_or(std::vector<std::pair<std::int64_t, std::int64_t>>{});
  auto found = find_types(*model_, [&](const DataTypeManager& types, const DataTypeRecord& t) {
    return t.kind == TypeKind::Composite && !t.is_union && in_ranges(ranges, types.length(t.id));
  }, {});
  show_found(tr("structures of size %1").arg(text.trimmed()), found);
}

void DataTypesPanel::find_structures_by_offset(const QString& text) {
  // OffsetIterator: getComponents' offsets, a structure that isn't packed having an undefined
  // component at each byte its defined ones don't cover.
  const auto ranges = number_ranges(text).value_or(std::vector<std::pair<std::int64_t, std::int64_t>>{});
  auto found = find_types(*model_, [&](const DataTypeManager& types, const DataTypeRecord& t) {
    if (t.kind != TypeKind::Composite || t.is_union) return false;
    for (const program::TypeComponent& c : t.components) {
      if (in_ranges(ranges, c.offset)) return true;
    }
    if (t.packing >= 0) return false;
    const int length = types.length(t.id);
    for (const auto& [low, high] : ranges) {
      for (std::int64_t at = std::max<std::int64_t>(low, 0); at <= high && at < length; ++at) {
        const bool covered = std::ranges::any_of(t.components, [&](const program::TypeComponent& c) { return at >= c.offset && at < c.offset + std::max(c.length, 1); });
        if (!covered) return true;
      }
    }
    return false;
  }, {});
  show_found(tr("structures with a member at offset %1").arg(text.trimmed()), found);
}

void DataTypesPanel::show_found(const QString& what, const std::shared_ptr<std::vector<FoundType>>& found) {
  const auto row = [found](int r) -> const FoundType& { return (*found)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(found->size());
  t.columns = {
      {"type", tr("Data Type"), [row](int r) { return qs(row(r).path); }},
      {"in", tr("In"), [row](int r) { return row(r).root; }},
      {"kind", tr("Kind"), [row](int r) { return row(r).kind; }},
      {"size", tr("Size"), [row](int r) { return row(r).size >= 0 ? QString::number(row(r).size) : QString(); },
       [row](int a, int b) { return row(a).size < row(b).size; }, true},
  };
  t.stretch = "type";
  t.all_columns = true;
  QPointer<DataTypesPanel> self(this);
  t.activate = [self, row](int r) {
    if (self == nullptr) return;
    // The filter may hide it: shown again by its name.
    if (!self->select(row(r).root, row(r).path)) {
      self->set_filter({});
      self->select(row(r).root, row(r).path);
    }
    Q_EMIT self->show_wanted();
  };
  const int n = t.count;
  Q_EMIT results_ready(n == 0 ? tr("No %1").arg(what) : tr("%n of the %1", nullptr, n).arg(what), std::move(t));
}

// --- Create Labels from Enums ------------------------------------------------------------------

void DataTypesPanel::create_labels_from_enums() {
  if (program_ == nullptr || !program_->loaded()) return ui::notify(this, tr("Open a program to make the labels in"), Tone::Warning);
  if (!program_->read_only_reason().isEmpty()) return say_unchangeable(this, nullptr, program_.data());
  const listing::ListingModel& m = program_->listing();
  const program::Program& p = m.program();
  QJsonArray items;
  int failed = 0;
  bool existed = false;
  std::set<std::pair<std::string, std::string>> asked;  // (address, name), each once
  for (const QModelIndex& at : view_->selectionModel()->selectedIndexes()) {
    const DataTypesModel::Item it = model_->item(at);
    if (it.kind != DataTypesModel::NodeKind::Type || it.types == nullptr) continue;
    const DataTypeRecord* t = it.types->find(it.id);
    if (t == nullptr || t->kind != TypeKind::Enum) continue;
    // getValues, each with getName(value): its first name.
    std::vector<std::int64_t> values;
    for (const auto& [name, value] : t->values) {
      if (std::ranges::find(values, value) == values.end()) values.push_back(value);
    }
    std::ranges::sort(values);
    for (const std::int64_t value : values) {
      const auto named = std::ranges::find_if(t->values, [&](const auto& v) { return v.second == value; });
      const std::string label = p.profile().replace_invalid_symbol_chars(named->first);
      // addressFactory.getAddress(Long.toHexString(value)).
      char hex[24];
      std::snprintf(hex, sizeof hex, "%llx", static_cast<unsigned long long>(value));
      const auto address = p.addresses().parse(hex);
      if (!address) continue;
      if (p.block_at(*address) == nullptr) {
        ++failed;
        continue;
      }
      // getGlobalSymbol(name, address): one of that name in the global namespace there.
      bool there = false;
      for (const listing::ListingModel::StoredSymbol& s : m.symbols_at(*address)) {
        const program::Symbol* sym = m.symbols().find(s.id);
        there = there || (s.name == label && sym != nullptr && sym->parent == 0);
      }
      if (there) {
        existed = true;
        continue;
      }
      const std::string where = program::ghidra_address_string(*address);
      if (!asked.emplace(where, label).second) continue;
      items.append(QJsonObject{{QStringLiteral("op"), QStringLiteral("create_label")},
                               {QStringLiteral("address"), qs(where)},
                               {QStringLiteral("name"), qs(label)},
                               {QStringLiteral("source"), QStringLiteral("user")}});
    }
  }
  if (!items.isEmpty()) {
    const auto not_made = [&](const Error& error) { ui::notify_error(this, tr("Couldn't create the labels: %1").arg(qs(error.message))); };
    auto changes = changes_of(tr("Create Labels From Selected Enum Data Types"), items);
    if (!changes) return not_made(changes.error());
    if (auto r = program_->apply_changeset(*changes); !r) return not_made(r.error());
  }
  if (failed > 0) {
    // One toast says both what was made and what couldn't be.
    const int made = static_cast<int>(items.size());
    const QString name = program_->name();
    const QString made_text = made == 0 ? tr("Created no labels") : tr("Created %n label(s)", nullptr, static_cast<int>(made));
    QString said = failed == 1 ? tr("%1; 1 value isn't an address in %2's memory").arg(made_text, name)
                               : tr("%1; %2 values aren't addresses in %3's memory").arg(made_text, QString::number(failed), name);
    if (existed) said += tr("; some labels already exist");
    Note note;
    if (made > 0) note.undo = ui::undo_last(this, program_.data());
    return ui::notify(this, said, Tone::Warning, std::move(note));
  }
  QString said = items.isEmpty() ? tr("Couldn't create any labels for the selected data types.") : tr("Labels created: %1.").arg(items.size());
  if (existed) said += tr(" Some labels already exist.");
  Q_EMIT message(said);
}

// --- Function data types (CaptureFunctionDataTypesAction, ApplyFunctionDataTypesAction) ---------

namespace {

QJsonArray ranges_of(const program::AddressSet& set) {
  QJsonArray out;
  for (const auto& [first, last] : set.ranges()) {
    out.append(QJsonObject{{QStringLiteral("address"), qs(program::ghidra_address_string(first))}, {QStringLiteral("end"), qs(program::ghidra_address_string(last))}});
  }
  return out;
}

}  // namespace

void DataTypesPanel::capture_function_types() {
  const QString title = tr("Capture Function Data Types");
  if (program_ == nullptr || !program_->loaded()) return ui::notify(this, tr("Open a program to capture its function types"), Tone::Warning);
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  if (it.kind != DataTypesModel::NodeKind::Root || (it.archive == nullptr && it.program == nullptr)) {
    return ui::notify(this, tr("Select the archive or program to capture into"), Tone::Warning);
  }
  // informNotModifiable.
  if (it.program != nullptr && !it.program->read_only_reason().isEmpty()) return say_unchangeable(this, nullptr, it.program);
  if (it.archive != nullptr && !it.archive->editable()) return say_unchangeable(this, it.archive, nullptr);
  const QString into = it.archive != nullptr ? it.archive->name() : it.program->name();
  const auto not_captured = [&](const Error& error) {
    ui::notify_error(this, tr("Couldn't capture the function types into %1: %2").arg(into, qs(error.message)));
  };
  const listing::ListingModel& m = program_->listing();
  const std::string program_name = m.program().name();
  QString category = QString::fromStdString(store_.get(keys::data_types_capture_category));
  category.replace(QStringLiteral("{program}"), qs(program_name));
  QJsonObject op{{QStringLiteral("op"), QStringLiteral("function_capture")}, {QStringLiteral("category"), category}};
  const std::string from = "program:" + program_->path().toStdString();
  if (it.archive != nullptr) op.insert(QStringLiteral("from"), qs(from));
  // The listing's selection, else all of memory.
  if (selection_source_) {
    const program::AddressSet selected = selection_source_();
    if (!selected.empty()) op.insert(QStringLiteral("ranges"), ranges_of(selected));
  }
  auto changes = changes_of(title, QJsonArray{op});
  if (!changes) return not_captured(changes.error());
  Result<void> done;
  {
    Busy busy;
    if (it.archive != nullptr) {
      auto applied = it.archive->apply(*changes, [this](const std::string& name) { return source_types(name); },
                                       [this, from](const std::string& name) -> listing::ListingModel* {
                                         return program_ != nullptr && program_->loaded() && name == from ? &program_->listing() : nullptr;
                                       });
      if (!applied) done = std::unexpected(applied.error());
    } else {
      done = apply(it, *changes);
    }
  }
  if (!done) return not_captured(done.error());
  Q_EMIT message(tr("Captured function data types to \"%1\".").arg(into));
}

void DataTypesPanel::apply_function_types() {
  const QString title = tr("Apply Function Data Types");
  if (program_ == nullptr || !program_->loaded()) return ui::notify(this, tr("Open a program to apply the function types to"), Tone::Warning);
  if (!program_->read_only_reason().isEmpty()) return say_unchangeable(this, nullptr, program_.data());
  const DataTypesModel::Item it = model_->item(view_->currentIndex());
  const bool place = it.kind == DataTypesModel::NodeKind::Root || it.kind == DataTypesModel::NodeKind::Category;
  if (!place || (it.archive == nullptr && it.program == nullptr)) return ui::notify(this, tr("Select an archive, a program or a category to apply from"), Tone::Warning);
  const QString from = it.archive != nullptr ? it.archive->name() : it.program->name();
  const auto not_applied = [&](const Error& error) {
    ui::notify_error(this, tr("Couldn't apply the function types from %1: %2").arg(from, qs(error.message)));
  };
  const std::string category = it.kind == DataTypesModel::NodeKind::Category ? it.path : std::string("/");
  QJsonObject op{{QStringLiteral("op"), QStringLiteral("apply_function_types")},
                 {QStringLiteral("from"), QJsonArray{QJsonObject{{QStringLiteral("archive"), qs(source_name(it))}, {QStringLiteral("category"), qs(category)}}}},
                 {QStringLiteral("source"), qs(store_.get(keys::data_types_apply_source))},
                 {QStringLiteral("always_replace"), store_.get(keys::data_types_apply_always_replace)},
                 {QStringLiteral("bookmarks"), store_.get(keys::data_types_apply_bookmarks)}};
  auto changes = changes_of(title, QJsonArray{op});
  if (!changes) return not_applied(changes.error());
  Result<void> done;
  {
    Busy busy;
    done = program_->apply_changeset(*changes, [this](const std::string& name) { return source_types(name); });
  }
  if (!done) return not_applied(done.error());
  Q_EMIT message(category == "/" ? tr("Applied function data types from \"%1\".").arg(from)
                                 : tr("Applied function data types from %1 in \"%2\".").arg(qs(category), from));
}

// --- Program architecture (SetArchiveArchitectureAction, ClearArchiveArchitectureAction) --------

bool DataTypesPanel::saved_first(ArchiveDocument* archive) { return saved_before_architecture(this, archive, false); }

void DataTypesPanel::set_architecture(ArchiveDocument* archive) {
  const QString title = tr("Set Architecture");
  if (archive == nullptr || !archive->editable()) return;
  if (!saved_first(archive)) return;
  auto services = import_services(archives_.install_root(), archives_.profile());
  if (!services) return ui::notify_error(this, tr("Couldn't read the languages to choose from: %1").arg(qs(services.error().message)));
  const std::shared_ptr<const ImportServices> keep = *services;
  const lang::LanguageRegistry& languages = keep->languages;
  const auto& current = archive->types().architecture();
  // The languages to choose from, their compilers as chips: the archive's types are laid out
  // with the chosen one's data organization.
  Picker k;
  k.title = tr("Which architecture should %1 have?").arg(archive->name());
  k.body = current ? tr("Its types are laid out with the chosen compiler's data organization; now <b>%1 / %2</b>.")
                         .arg(qs(current->first).toHtmlEscaped(), qs(current->second).toHtmlEscaped())
                   : tr("Its types are laid out with the chosen compiler's data organization; now it has none.");
  k.icon = "cpu";
  k.accept = tr("Set architecture");
  const lang::LanguageDescription* had = current ? languages.find(current->first) : nullptr;
  const LanguageRows rows = language_rows(k, languages, had != nullptr ? had->processor : std::string(), current);
  if (!current) {
    // It starts on the language of the program in front, with its compiler; with no program, on none.
    k.current = -1;
    k.note = tr("Choose the processor, then its compiler.");
    for (std::size_t row = 0; program_ != nullptr && program_->loaded() && row < rows.languages.size(); ++row) {
      const program::Program& front = program_->program();
      if (rows.languages[row]->id != front.language_id()) continue;
      k.current = static_cast<int>(row);
      for (int choice = 0; choice < k.rows[row].choices.size(); ++choice) {
        if (rows.at(k.current, choice).second == front.compiler_spec_id()) k.rows[row].choice = choice;
      }
    }
  }
  k.live = [&](int row, int choice) {
    const auto [language, spec] = rows.at(row, choice);
    PickerLive said;
    if (current && current->first == language && current->second == spec) {
      said.note = tr("This is the architecture %1 has.").arg(archive->name().toHtmlEscaped());
      said.hold = true;
      return said;
    }
    said.note = tr("From <b>%1</b> to <b>%2 / %3</b>; undo takes it back.")
                    .arg(current ? qs(current->first + " / " + current->second).toHtmlEscaped() : tr("none"), qs(language).toHtmlEscaped(), qs(spec).toHtmlEscaped());
    return said;
  };
  const std::optional<PickedRow> picked = pick_in_dialog(this, k);
  if (!picked) return;
  const std::pair<std::string, std::string> ids = rows.at(picked->row, picked->choice);
  const std::string& language_id = ids.first;
  const std::string& compiler_id = ids.second;
  const lang::LanguageDescription* chosen = rows.languages[static_cast<std::size_t>(picked->row)];
  // No question after the choice: the toast's Undo takes it back.
  const auto info = [&languages](const std::string& id) -> std::optional<changeset::LanguageInfo> {
    const lang::LanguageDescription* d = languages.find(id);
    if (d == nullptr) return std::nullopt;
    const auto truncated = d->truncated_spaces.find("ram");
    return changeset::LanguageInfo{d->version, d->processor, truncated != d->truncated_spaces.end() ? truncated->second * 8 : d->size};
  };
  const auto run = [&](bool clear) -> Result<changeset::Applied> {
    QJsonObject op{{QStringLiteral("op"), QStringLiteral("archive_architecture")},
                   {QStringLiteral("language"), qs(language_id)},
                   {QStringLiteral("compiler"), qs(compiler_id)},
                   {QStringLiteral("version"), qs(chosen->version)}};
    if (clear) op.insert(QStringLiteral("update"), QStringLiteral("clear"));
    auto changes = changes_of(title, QJsonArray{op});
    if (!changes) return std::unexpected(changes.error());
    Busy busy;
    return archive->apply(*changes, {}, {}, info);
  };
  auto applied = run(false);
  if (!applied && (applied.error().message.find("processors differ") != std::string::npos || applied.error().message.find("larger default address space") != std::string::npos)) {
    // IncompatibleLanguageException: clear what the old architecture made, or leave it.
    Ask a;
    a.kind = AskKind::Warning;
    a.title = tr("Clear the custom storage in %1?").arg(archive->name());
    a.body = tr("Its custom variable storage can't be translated to %1 / %2. Clearing it lets the change go on; undo brings it back.")
                 .arg(qs(language_id).toHtmlEscaped(), qs(compiler_id).toHtmlEscaped());
    a.accept = tr("Clear storage and set");
    a.enter_cancels = true;
    if (!ui::ask(this, a).accepted()) return;
    applied = run(true);
  }
  if (!applied) return ui::notify_error(this, tr("Couldn't set the architecture of %1: %2").arg(archive->name(), qs(applied.error().message)));
  Note note;
  note.undo = ui::undo_last(this, archive);
  ui::notify(this, tr("Set the architecture of %1 to %2 / %3").arg(archive->name(), qs(language_id), qs(compiler_id)), Tone::Success, std::move(note));
}

void DataTypesPanel::clear_architecture(ArchiveDocument* archive) {
  const QString title = tr("Clear Architecture");
  if (archive == nullptr || !archive->editable() || !archive->types().architecture()) return;
  if (!saved_before_architecture(this, archive, true)) return;
  // No question: the toast's Undo takes it back.
  const auto not_cleared = [&](const Error& error) {
    ui::notify_error(this, tr("Couldn't clear the architecture of %1: %2").arg(archive->name(), qs(error.message)));
  };
  auto changes = changes_of(title, QJsonArray{QJsonObject{{QStringLiteral("op"), QStringLiteral("archive_architecture")}}});
  if (!changes) return not_cleared(changes.error());
  Result<changeset::Applied> applied = fail(Errc::Internal, "");
  {
    Busy busy;
    applied = archive->apply(*changes);
  }
  if (!applied) return not_cleared(applied.error());
  Note note;
  note.undo = ui::undo_last(this, archive);
  ui::notify(this, tr("Cleared the architecture of %1: its types use the default data organization").arg(archive->name()), Tone::Success, std::move(note));
}

}  // namespace geryon::ui
