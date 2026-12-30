// A typedef's dialog.

#include "type_editor/typedef_dialog.hh"

#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>

#include "geryon/changeset/changeset.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data.hh"
#include "geryon/program/data_types.hh"
#include "geryon/program/settings.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/drop_down.hh"
#include "geryon/ui/program_document.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }
changeset::Value text(const std::string& s) { return changeset::Value::text(s); }

/// The path of `name` in `category` ("/" or none is the root).
std::string joined(const std::string& category, const std::string& name) { return (category == "/" ? std::string() : category) + "/" + name; }

}  // namespace

QString not_a_type(const Error& error, const QString& text) {
  if (error.code == Errc::NotFound) return QObject::tr("There's no type %1 here").arg(text.trimmed());
  QString why = qs(error.message);
  if (!why.isEmpty()) why[0] = why[0].toUpper();
  return why;
}

TypedefDialog::TypedefDialog(TypeEditorTab::Target target, std::optional<std::int64_t> id, std::string category, QWidget* parent)
    : FormDialog(parent, QStringLiteral("typedef"), QSize(560, 0)), target_(std::move(target)), id_(id), category_(std::move(category)) {
  setObjectName(QStringLiteral("TypedefDialog"));
  edit::Editor* e = target_.editor();
  const program::DataTypeManager* types = e != nullptr ? &e->types() : nullptr;
  const program::DataTypeRecord* t = types != nullptr && id_ ? types->find(*id_) : nullptr;
  if (t != nullptr) {
    path_ = types->path(*id_);
    category_ = types->type_category(*id_);
  }
  set_title(id_ ? tr("Edit the typedef %1").arg(t != nullptr ? qs(types->name(*id_)) : QString()) : tr("New typedef"));
  set_icon("type");
  QFormLayout* form = form_rows(body());
  name_ = new QLineEdit(this);
  name_->setObjectName(QStringLiteral("TypedefName"));
  if (t != nullptr) name_->setText(qs(types->name(*id_)));
  if (id_) name_->setToolTip(tr("Its name: an auto-named typedef given one keeps it"));
  form->addRow(tr("Name"), name_);
  base_ = new QLineEdit(this);
  base_->setObjectName(QStringLiteral("TypedefBase"));
  base_->setPlaceholderText(tr("int, char *, a path"));
  if (t != nullptr) base_->setText(qs(t->target == 0 ? std::string("undefined") : types->path(t->target)));
  QStringList names;
  if (types != nullptr) {
    for (const program::DataTypeRecord* r : types->listed()) names << qs(types->path(r->id));
  }
  for (const char* b : {"byte", "word", "dword", "qword", "char", "uchar", "short", "ushort", "int", "uint", "long", "ulong", "longlong", "ulonglong", "float",
                        "double", "bool", "pointer", "undefined1", "undefined2", "undefined4", "undefined8", "wchar_t"}) {
    names << QString::fromLatin1(b);
  }
  names.removeDuplicates();
  complete_types(base_, names, types);
  base_->setToolTip(id_ ? tr("The type it names: a new one replaces its definition") : tr("The type it names"));
  form->addRow(tr("Type"), base_);
  auto* in = new QLabel(category_.empty() || category_ == "/" ? target_.name() : qs(category_), this);
  in->setObjectName(QStringLiteral("TypedefCategory"));
  in->setTextFormat(Qt::PlainText);
  form->addRow(tr("Category"), in);
  // TypedefDB.getDescription: its base's; a typedef keeps none of its own.
  const program::DataTypeRecord* base = t != nullptr ? types->find(types->typedef_base(*id_)) : nullptr;
  const std::optional<std::string> said = base != nullptr ? (base->description ? base->description : base->comment) : std::nullopt;
  if (said && !said->empty()) {
    auto* description = new QLabel(qs(*said), this);
    description->setObjectName(QStringLiteral("TypedefDescription"));
    description->setTextFormat(Qt::PlainText);
    description->setWordWrap(true);
    description->setToolTip(tr("Its base type's: a typedef keeps no description of its own"));
    form->addRow(tr("Description"), description);
  }
  if (id_) {
    QPushButton* settings = add_secondary(tr("Settings…"), false, "settings");
    settings->setObjectName(QStringLiteral("TypedefSettings"));
    connect(settings, &QPushButton::clicked, this, &TypedefDialog::open_settings);
  }
  set_accept(id_ ? tr("Save") : tr("Create"));
  connect(name_, &QLineEdit::textChanged, this, &TypedefDialog::check);
  connect(base_, &QLineEdit::textChanged, this, &TypedefDialog::check);
  if (const QString why = target_.read_only_reason(); !why.isEmpty()) {
    set_check(why);
  } else {
    check();
  }
}

void TypedefDialog::set_base(const QString& text) { base_->setText(text); }

void TypedefDialog::check() {
  edit::Editor* e = target_.editor();
  if (e == nullptr || !target_.read_only_reason().isEmpty()) return;
  const program::DataTypeManager& types = e->types();
  const QString name = name_->text().trimmed(), base = base_->text().trimmed();
  QString named, based;
  if (name.contains(QLatin1Char('/'))) {
    named = tr("A name can't have /");
  } else if (const program::DataTypeRecord* there = types.listed_named(joined(category_, name.toStdString())); !name.isEmpty() && there != nullptr && there->id != id_) {
    named = tr("A type named %1 already exists in %2").arg(name, category_.empty() || category_ == "/" ? target_.name() : qs(category_));
  }
  if (!base.isEmpty()) {
    if (const auto type = e->parse_type(base.toStdString()); !type) based = not_a_type(type.error(), base);
  }
  set_problem({});
  set_field_problem(name_, named);
  set_field_problem(base_, based);
  accept_button()->setEnabled(!name.isEmpty() && !base.isEmpty() && named.isEmpty() && based.isEmpty());
}

void TypedefDialog::open_settings() {
  // A program's typedef offers all its settings, an archive's only its TypeDef ones.
  edit::Editor* e = target_.editor();
  if (e == nullptr || !id_) return;
  const program::DataTypeManager& types = e->types();
  const auto defs = target_.program != nullptr ? program::settings_definitions(types, *id_) : program::typedef_settings_definitions(types, *id_);
  if (defs.empty()) return set_note(tr("Its base type offers no settings for a typedef here"));
  const program::DataSettings settings =
      target_.program != nullptr ? target_.program->listing().data_settings() : program::DataSettings::of_types(types);
  SettingsDialog dialog(tr("Default settings of %1").arg(qs(types.name(*id_))), SettingsDialog::rows_for(types, settings, defs, program::DataSettings::Level::Type, {}, 0, *id_), this);
  if (dialog.exec() == QDialog::Accepted) settings_ = dialog.edits();
}

Result<changeset::ChangeSet> TypedefDialog::changes() const {
  edit::Editor* e = target_.editor();
  if (e == nullptr) return fail(Errc::NotFound, "It's closed.");
  const program::DataTypeManager& types = e->types();
  changeset::ChangeSet cs;
  cs.origin = "typedef dialog";
  const auto item = [](std::string op, changeset::Value::Object fields) {
    changeset::Item i;
    i.op = std::move(op);
    i.fields = std::move(fields);
    return i;
  };
  const std::string name = name_->text().trimmed().toStdString();
  if (name.empty()) return fail(Errc::InvalidArgument, "Name required");
  const std::string base = base_->text().trimmed().toStdString();
  if (base.empty()) return fail(Errc::InvalidArgument, "Data type required");
  if (!id_) {
    const std::string path = joined(category_, name);
    cs.label = "Create Typedef " + path;
    cs.items.push_back(item("type_define", {{"kind", text("typedef")}, {"path", text(path)}, {"type", text(base)}}));
    return cs;
  }
  const program::DataTypeRecord* t = types.find(*id_);
  if (t == nullptr) return fail(Errc::NotFound, path_ + " is gone");
  cs.label = "Edit Typedef " + types.name(*id_);
  std::string at = path_;
  if (name != types.name(*id_)) {
    cs.items.push_back(item("type_rename", {{"type", text(at)}, {"name", text(name)}}));
    at = joined(category_, name);
  }
  const std::string old_base = t->target == 0 ? std::string("undefined") : types.path(t->target);
  if (base != old_base) {
    // replaceWith of a typedef of the new base, which keeps its name; its typedef settings are the
    // new definition's (none), so those stored are set again after it.
    changeset::Value::Object define{{"kind", text("typedef")}, {"path", text(at)}, {"type", text(base)}};
    cs.items.push_back(item("type_replace_definition", {{"type", text(at)}, {"define", changeset::Value::object(std::move(define))}}));
    for (const auto& [key, value] : t->settings) {
      if (std::ranges::any_of(settings_, [&](const SettingsDialog::Edit& ed) { return ed.key == key; })) continue;
      changeset::Value::Object f{{"type", text(at)}, {"name", text(key)}};
      if (const auto* n = std::get_if<std::int64_t>(&value)) {
        f.emplace_back("value", changeset::Value::integer(*n));
      } else {
        f.emplace_back("value", text(std::get<std::string>(value)));
      }
      cs.items.push_back(item("type_setting", std::move(f)));
    }
  }
  for (const SettingsDialog::Edit& ed : settings_) {
    changeset::Value::Object f{{"type", text(at)}, {"name", text(ed.key)}};
    if (ed.value) {
      if (const auto* n = std::get_if<std::int64_t>(&*ed.value)) {
        f.emplace_back("value", changeset::Value::integer(*n));
      } else {
        f.emplace_back("value", text(std::get<std::string>(*ed.value)));
      }
    }
    cs.items.push_back(item("type_setting", std::move(f)));
  }
  return cs;
}

void TypedefDialog::accept() {
  if (accept_button() != nullptr && !accept_button()->isEnabled()) return;
  auto cs = changes();
  if (!cs) return set_problem(qs(cs.error().message));
  if (!cs->items.empty()) {
    if (auto r = target_.apply(*cs, [](const std::string&) -> const program::DataTypeManager* { return nullptr; }); !r) return set_problem(qs(r.error().message));
  }
  made_ = joined(category_, name_->text().trimmed().toStdString());
  FormDialog::accept();
}

}  // namespace geryon::ui
