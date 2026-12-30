// Edit Function Signature for a function definition (DataTypeEditorManager's
// DTMEditFunctionSignatureDialog, AbstractEditFunctionSignatureDialog's layout).

#include "type_editor/function_definition_dialog.hh"

#include <QComboBox>
#include <QFormLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include "geryon/changeset/changeset.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/data_types.hh"
#include "geryon/ui/archive_document.hh"
#include "geryon/ui/components.hh"
#include "geryon/ui/fonts.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/signature.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

changeset::Value text(const std::string& s) { return changeset::Value::text(s); }

/// A parsed type as the type ops name it: a stored one by its path, an array's dimensions
/// outermost first after what it holds.
std::string spec_text(const program::DataTypeManager& types, const edit::TypeSpec& t) {
  using K = edit::TypeSpec::Kind;
  switch (t.kind) {
    case K::Stored: return t.id == 0 ? std::string("undefined") : types.path(t.id);
    case K::Builtin: return t.builtin != nullptr ? std::string(t.builtin->name) : std::string("undefined");
    case K::Pointer:
      if (t.target == nullptr) return t.count > 0 ? "pointer" + std::to_string(8 * t.count) : std::string("pointer");
      return spec_text(types, *t.target) + " *";
    case K::Array: {
      std::string dims;
      const edit::TypeSpec* at = &t;
      while (at->kind == K::Array && at->target != nullptr) {
        dims += "[" + std::to_string(at->count) + "]";
        at = at->target.get();
      }
      return spec_text(types, *at) + dims;
    }
    case K::Defined: return t.defined != nullptr ? t.defined->name : std::string("undefined");
  }
  return "undefined";
}

}  // namespace

FunctionDefinitionDialog::FunctionDefinitionDialog(TypeEditorTab::Target target, std::optional<std::int64_t> id, std::string category, QWidget* parent)
    : FormDialog(parent, QStringLiteral("function_definition"), QSize(640, 0)), target_(std::move(target)), id_(id), category_(std::move(category)) {
  setObjectName(QStringLiteral("FunctionDefinitionDialog"));
  edit::Editor* e = target_.editor();
  set_title(!id_ ? tr("New function definition") : tr("Edit the function definition %1").arg(e != nullptr ? qs(e->types().name(*id_)) : QString()));
  set_state(tr("In %1").arg(category_.empty() || category_ == "/" ? target_.name() : target_.name() + qs(category_)));
  set_icon("square-function");
  QFormLayout* form = form_rows(body());
  signature_ = new QLineEdit(this);
  signature_->setObjectName(QStringLiteral("FunctionDefinitionSignature"));
  signature_->setFont(code_face(signature_->font()));
  signature_->setText(e != nullptr ? signature_text(e->definition_prototype(id_)) : QStringLiteral("undefined newFunction(void)"));
  form->addRow(tr("Signature"), signature_);
  convention_ = new QComboBox(this);
  convention_->setObjectName(QStringLiteral("FunctionDefinitionConvention"));
  // "unknown", "default", then the manager's defined ones; the definition's own after them where
  // it isn't one of those.
  QStringList names{QStringLiteral("unknown"), QStringLiteral("default")};
  if (e != nullptr) {
    for (const std::string& n : e->defined_calling_convention_names()) {
      if (!names.contains(qs(n))) names << qs(n);
    }
  }
  QString current = QStringLiteral("unknown");
  bool noreturn = false;
  if (e != nullptr && id_) {
    if (auto d = e->definition_edit(id_)) {
      current = qs(d->convention.empty() ? std::string("unknown") : d->convention);
      noreturn = d->noreturn;
    }
  }
  if (!names.contains(current)) names << current;
  convention_->addItems(names);
  convention_->setCurrentText(current);
  form->addRow(tr("Calling convention"), convention_);
  noreturn_ = new Switch(this);
  noreturn_->setObjectName(QStringLiteral("FunctionDefinitionNoReturn"));
  noreturn_->setAccessibleName(tr("No return"));
  noreturn_->setChecked(noreturn);
  body()->addWidget(option_row(tr("No return"), tr("The code after a call to it isn't reached"), noreturn_, this));
  set_accept(id_ ? tr("Save") : tr("Create"));
  // The name in it is what's typed first, so all of it is selected when shown.
  signature_->setFocus();
  signature_->selectAll();
  if (const QString why = target_.read_only_reason(); !why.isEmpty()) set_check(why);
}

Result<changeset::ChangeSet> FunctionDefinitionDialog::changes() const {
  edit::Editor* e = target_.editor();
  if (e == nullptr) return fail(Errc::NotFound, "It's closed.");
  // parseSignature: against the definition (or the "newFunction" template); "Invalid Signature".
  auto edit = e->definition_edit(id_);
  if (!edit) return std::unexpected(edit.error());
  if (auto parsed = e->parse_signature(*edit, signature_->text().toStdString(), true); !parsed) {
    return fail(Errc::InvalidArgument, parsed.error().message);
  }
  using changeset::Value;
  Value::List params;
  for (const edit::EditedVariable& p : edit->params) {
    Value::Object o{{"type", text(spec_text(e->types(), p.type))}};
    if (!p.name.empty()) o.emplace_back("name", text(p.name));
    params.push_back(Value::object(std::move(o)));
  }
  Value::Object fields;
  if (id_) {
    fields.emplace_back("type", text(e->types().path(*id_)));
    // A name another type of the category has: Java goes on with nothing changed; said here instead.
    const std::string where = e->types().type_category(*id_);
    const program::DataTypeRecord* there = e->types().listed_named((where == "/" ? std::string() : where) + "/" + edit->name);
    if (there != nullptr && there->id != *id_) return fail(Errc::InvalidArgument, edit->name + " already exists.");
  } else {
    fields.emplace_back("category", text(category_.empty() ? std::string("/") : category_));
  }
  fields.emplace_back("name", text(edit->name));
  fields.emplace_back("return", text(spec_text(e->types(), edit->result.type)));
  fields.emplace_back("params", Value::list(std::move(params)));
  if (edit->varargs) fields.emplace_back("varargs", Value::boolean(true));
  if (noreturn_->isChecked()) fields.emplace_back("noreturn", Value::boolean(true));
  const std::string convention = convention_->currentText().trimmed().toStdString();
  if (!convention.empty() && convention != "unknown") fields.emplace_back("convention", text(convention));
  changeset::ChangeSet cs;
  cs.label = id_ ? "Edit Function Definition" : "Create Function Definition";
  cs.origin = "function definition dialog";
  changeset::Item item;
  item.op = "type_function_signature";
  item.fields = std::move(fields);
  cs.items.push_back(std::move(item));
  return cs;
}

void FunctionDefinitionDialog::accept() {
  if (!accept_button()->isEnabled()) return;
  // What's wrong is said under the signature: the convention is chosen from those there are.
  const auto refused = [this](const Error& error) {
    QString why = qs(error.message);
    if (why.endsWith(QLatin1Char('.'))) why.chop(1);
    set_field_problem(signature_, why);
    signature_->setFocus();
  };
  set_field_problem(signature_, {});
  auto cs = changes();
  if (!cs) return refused(cs.error());
  if (auto r = target_.apply(*cs, [](const std::string&) -> const program::DataTypeManager* { return nullptr; }); !r) return refused(r.error());
  // Where it went: the name as parsed, in its category.
  edit::Editor* e = target_.editor();
  const changeset::Item& item = cs->items.front();
  const changeset::Value* name = item.get("name");
  const std::string category = id_ && e != nullptr ? e->types().type_category(*id_) : (category_.empty() ? std::string("/") : category_);
  applied_ = (category == "/" ? std::string() : category) + "/" + (name != nullptr && name->as_text() != nullptr ? *name->as_text() : std::string());
  FormDialog::accept();
}

}  // namespace geryon::ui
