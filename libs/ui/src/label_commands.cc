// The Edit menu's label and memory commands: LabelMgrPlugin's Add Label, Edit Label (renamed
// where the name is drawn, in the listing and the decompiler), Set Operand Label, the label
// history of an address or of the whole program; the Memory Map's Expand Block and Rename Overlay.

#include <QCheckBox>
#include <QClipboard>
#include <QDateTime>
#include <QFontMetricsF>
#include <QGuiApplication>
#include <QKeyEvent>
#include <QLineEdit>
#include <QPointer>
#include <QSpinBox>
#include <QTimer>
#include <QTreeView>
#include <QVBoxLayout>

#include <algorithm>
#include <cmath>
#include <limits>
#include <optional>
#include <set>
#include <vector>

#include "geryon/changeset/changeset.hh"
#include "geryon/compat/compat.hh"
#include "geryon/edit/editor.hh"
#include "geryon/program/code_units.hh"
#include "geryon/program/instructions.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/program.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "geryon/ui/decompiler_view.hh"
#include "geryon/ui/edit_box.hh"
#include "geryon/ui/edit_commands.hh"
#include "geryon/ui/form_dialog.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/in_place_edit.hh"
#include "geryon/ui/item_menu.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/shell_style.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/words.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"
#include "refusal.hh"

namespace geryon::ui {

namespace {

using changeset::Value;

changeset::Item make(std::string op, Value::Object fields) {
  changeset::Item i;
  i.op = std::move(op);
  i.fields = std::move(fields);
  return i;
}

/// "ns::name": the namespace's path and the name; none for a plain name.
std::pair<std::string, std::string> split_label(const std::string& text) {
  const std::size_t at = text.rfind("::");
  if (at == std::string::npos || at == 0) return {std::string(), text};
  return {text.substr(0, at), text.substr(at + 2)};
}

constexpr std::int64_t kGlobalNamespace = 0;

QString shown_address(program::Address a) { return QString::fromStdString(program::ghidra_address_string(a)); }

/// Where AddEditDialog.selectNamespace puts a new label: with the function it's in, unless
/// that function is still unnamed and starts here.
std::int64_t default_namespace(const listing::ListingModel& model, program::Address a) {
  const program::Symbol* primary = model.primary_symbol(a);
  const program::Function* function = model.function_containing(a);
  if (function == nullptr) return kGlobalNamespace;
  const bool at_entry = primary != nullptr && primary->type == model.symbols().function_type;
  if (at_entry && primary->source == model.symbols().default_source) return model.symbols().parent_namespace(*primary);
  return function->symbol != nullptr ? function->symbol->id : kGlobalNamespace;
}

/// The namespace a label's text leaves it in: `a::b::name` goes through a and b, made where
/// they're missing (as AddEditDialog.getOrCreateNamespaces), and a leading `::` starts from the
/// global namespace.
Result<std::int64_t> walk_namespaces(edit::Editor& editor, std::int64_t parent, QStringList parts) {
  parts.removeLast();
  for (const QString& part : parts) {
    if (part.isEmpty()) {
      parent = kGlobalNamespace;
      continue;
    }
    const std::string name = part.toStdString();
    auto found = editor.find_namespace(parent, name);
    if (!found) return std::unexpected(found.error());
    if (found->has_value()) {
      parent = **found;
      continue;
    }
    auto made = editor.create_namespace(parent, name, editor.user_source());
    if (!made) return std::unexpected(made.error());
    parent = *made;
  }
  return parent;
}

/// What a rename reaches, of a function or a label: it and what refers to it.
QString reach_of(const QString& name, int references) {
  const QString shown = name.toHtmlEscaped();
  if (references == 0) return QObject::tr("Renames <b>%1</b>; nothing refers to it").arg(shown);
  if (references == 1) return QObject::tr("Renames <b>%1</b> and its <b>1 reference</b>").arg(shown);
  return QObject::tr("Renames <b>%1</b> and its <b>%2 references</b>").arg(shown).arg(references);
}

/// `place` narrowed to the end of its text that is `name` ("ns::name"'s name); none if it doesn't
/// end with it.
std::optional<InPlace> narrowed(std::optional<InPlace> place, const QString& name) {
  if (!place || name.isEmpty()) return std::nullopt;
  if (place->text == name) return place;
  if (!place->text.endsWith(QStringLiteral("::") + name)) return std::nullopt;
  const QFontMetricsF fm(place->font);
  place->box.setLeft(place->box.left() + static_cast<int>(std::lround(fm.horizontalAdvance(place->text.left(place->text.size() - name.size())))));
  place->text = name;
  return place;
}

/// Where `name` is drawn under the cursor of the view whose viewport is `host`, the decompiler's
/// or the listing's; none if it isn't drawn there and wholly in view.
std::optional<InPlace> name_place(const QPointer<QWidget>& host, const QString& name) {
  if (host == nullptr || name.isEmpty()) return std::nullopt;
  if (auto* c = qobject_cast<DecompilerView*>(host->parentWidget())) return narrowed(c->cursor_name_place(), name);
  if (auto* listing = qobject_cast<ListingView*>(host->parentWidget())) return listing->cursor_name_place(name);
  return std::nullopt;
}

/// The name under the cursor as drawn, when nothing is stored for it (a default name, LAB_ or
/// DAT_): the decompiler's token, or the listing's label row.
QString drawn_name(QWidget* host) {
  if (host == nullptr) return {};
  if (auto* c = qobject_cast<DecompilerView*>(host->parentWidget())) {
    // A constant that points somewhere is a token like a name's, but not a name to edit.
    const std::optional<InPlace> place = c->cursor_name_place();
    if (!place || place->text.isEmpty() || place->text.front().isDigit() || place->text.front() == QLatin1Char('-')) return {};
    return place->text;
  }
  if (auto* listing = qobject_cast<ListingView*>(host->parentWidget())) return listing->cursor_field_name() == QLatin1String("Label") ? listing->cursor_text() : QString();
  return {};
}

}  // namespace

QString EditCommands::add_label_at(const std::shared_ptr<ProgramDocument>& doc, program::Address at, const QString& name, bool primary, bool pinned) {
  if (doc == nullptr) return tr("No program is open");
  const QString trimmed = name.trimmed();
  if (trimmed.isEmpty()) return tr("Type a name");
  const auto [space, leaf] = split_label(trimmed.toStdString());
  changeset::ChangeSet cs;
  cs.label = "Add Label";
  Value::Object fields{{"address", Value::text(at.str())}, {"name", Value::text(leaf)}};
  if (!space.empty()) fields.emplace_back("namespace", Value::text(space));
  if (pinned) fields.emplace_back("pinned", Value::boolean(true));
  cs.items.push_back(make("create_label", std::move(fields)));
  // AddEditDialog's Primary: SetLabelPrimaryCmd once it's there.
  if (primary) cs.items.push_back(make("set_primary_label", {{"address", Value::text(at.str())}, {"name", Value::text(leaf)}}));
  auto done = doc->apply_changeset(cs);
  return done ? QString() : refusal_text(done.error());
}

void EditCommands::add_label() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const program::Address at = where->named.value_or(where->address);
  // In place, as Label… is: a refused name stays in the box with why, to be put right.
  EditBox* box = make_box(*where, {tr("Add a label at %1"), {shown_address(at)}}, tr("Add"));
  if (box == nullptr) return;
  QLineEdit* name = box->add_line(tr("Name"), QString());
  name->setPlaceholderText(tr("name, or namespace::name"));
  QCheckBox* primary = box->add_check(tr("Primary"), false);
  QCheckBox* pinned = box->add_check(tr("Pinned"), false);
  box->set_apply([this, doc = where->document, at, name, primary, pinned] { return add_label_at(doc, at, name->text(), primary->isChecked(), pinned->isChecked()); });
  box->open();
}

QString EditCommands::set_operand_label_at(const std::shared_ptr<ProgramDocument>& doc, program::Address from, program::Address to, int op, const QString& name) {
  if (doc == nullptr) return tr("No program is open");
  const listing::ListingModel& model = doc->listing();
  const program::SymbolTable& st = model.symbols();
  changeset::ChangeSet cs;
  cs.label = "Set Label";
  Value::Object fields{{"from", Value::text(from.str())}, {"to", Value::text(to.str())}, {"op_index", Value::integer(op)}};
  const QString trimmed = name.trimmed();
  if (!trimmed.isEmpty()) {
    // SymbolChooserDialog: a label of that name there (its namespace with it), else one made.
    const std::string wanted = trimmed.toStdString();
    const program::Symbol* found = nullptr;
    for (const program::Symbol& s : st.all()) {
      if (s.address == to && (st.path(s) == wanted || st.name(s) == wanted)) {
        found = &s;
        if (st.path(s) == wanted) break;
      }
    }
    if (found == nullptr) {
      cs.items.push_back(make("create_label", {{"address", Value::text(to.str())}, {"name", Value::text(wanted)}}));
      fields.emplace_back("name", Value::text(wanted));
    } else {
      fields.emplace_back("name", Value::text(st.name(*found)));
      if (const program::Symbol* ns = st.find(st.parent_namespace(*found)); ns != nullptr) fields.emplace_back("namespace", Value::text(st.path(*ns)));
    }
  }
  cs.items.push_back(make("ref_symbol", std::move(fields)));
  auto done = doc->apply_changeset(cs);
  return done ? QString() : QString::fromStdString(done.error().message);
}

void EditCommands::set_operand_label() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  const std::optional<program::Address> to = view->operand_link_at_cursor();
  if (!to) return refuse(tr("Put the cursor on an operand's label"));
  const listing::ListingModel& model = view->model();
  const auto unit = model.defined_unit(view->cursor_address());
  const program::Address from = unit ? unit->first : view->cursor_address();
  // The operand that refers there: the first, where several do.
  std::optional<int> op;
  if (const auto refs = model.references().from().find(from); refs != model.references().from().end()) {
    for (const program::Reference& r : refs->second) {
      if (r.to == *to && r.op >= 0 && (!op || r.op < *op)) op = r.op;
    }
  }
  if (!op) return refuse(tr("No operand here refers to %1").arg(QString::fromStdString(program::ghidra_address_string(*to))));
  // The labels there, the primary first, the one the operand shows now lit; then a new one.
  const program::SymbolTable& st = model.symbols();
  std::optional<std::int64_t> shown;
  if (const auto refs = model.references().from().find(from); refs != model.references().from().end()) {
    for (const program::Reference& r : refs->second) {
      if (r.to == *to && r.op == *op && r.symbol_id) shown = r.symbol_id;
    }
  }
  const QString target = QString::fromStdString(program::ghidra_address_string(*to));
  struct Label {
    QString path;
    PickRow row;
    std::int64_t id = 0;
    bool primary = false;
  };
  std::vector<Label> labels;
  for (const program::Symbol& s : st.all()) {
    if (s.address != *to || (s.type != st.label_type && s.type != st.function_type)) continue;
    Label l{QString::fromStdString(st.path(s)), {}, s.id, st.primary(s)};
    l.row.title = QString::fromStdString(st.name(s));
    const program::Symbol* ns = st.find(st.parent_namespace(s));
    l.row.quiet = ns != nullptr ? QString::fromStdString(st.path(*ns)) : tr("Global");
    if (l.primary) l.row.trail = tr("primary");
    l.row.kind = s.type == st.function_type ? Kind::Function : Kind::Label;
    labels.push_back(std::move(l));
  }
  std::ranges::stable_partition(labels, &Label::primary);
  Pick k;
  k.title = tr("Which label does the operand show for %1?").arg(target);
  k.code = true;
  k.what = tr("label(s)");
  for (const Label& l : labels) {
    if (shown && *shown == l.id) k.current = static_cast<int>(k.rows.size());
    k.rows.push_back(l.row);
  }
  const int fresh = static_cast<int>(k.rows.size());
  // A typed name no row has adds a last row for a new label; one refused is said in it, the
  // pick open again.
  k.placeholder = tr("Filter, or name a new label");
  k.offer_last = true;
  QString name, refused, why;
  k.offer = [&](const QString& typed) {
    name = typed;
    if (typed.isEmpty() || std::ranges::any_of(labels, [&](const Label& l) { return l.row.title == typed || l.path == typed; })) return PickRow{};
    return PickRow{tr("New label %1").arg(typed), !why.isEmpty() && typed == refused ? why : tr("at %1").arg(target), {}, Kind::Label};
  };
  while (fresh > 0) {  // with no label there yet, straight to naming one
    const std::optional<int> chosen = ui::pick(&window_, k);
    if (!chosen) return;
    if (*chosen < fresh) {
      if (const QString failed = set_operand_label_at(doc, from, *to, *op, labels[static_cast<std::size_t>(*chosen)].path); !failed.isEmpty()) refuse(refusal_text(tr("set the operand's label"), failed));
      return;
    }
    why = set_operand_label_at(doc, from, *to, *op, name);
    if (why.isEmpty()) return;
    refused = name;
    k.text = name;
  }
  Prompt p;
  p.title = tr("Add a label at %1 for the operand to show?").arg(target);
  p.placeholder = tr("Name");
  p.accept = tr("Set label");
  p.hint = tr("A name has no spaces in it.");
  (void)prompt_until_done(&window_, p, [&](const QString& typed) { return set_operand_label_at(doc, from, *to, *op, typed.trimmed()); });
}

namespace {

/// `at`'s label history, every address's with none: LabelHistoryDialog's table, newest first.
std::vector<program::LabelHistoryEntry> history_of(const ProgramDocument& doc, std::optional<program::Address> at) {
  auto history = doc.program().label_history();
  if (!history) return {};
  std::vector<program::LabelHistoryEntry> chosen = std::move(*history);
  if (at) std::erase_if(chosen, [&at](const program::LabelHistoryEntry& e) { return e.address != *at; });
  std::ranges::stable_sort(chosen, std::greater{}, &program::LabelHistoryEntry::date);
  return chosen;
}

/// Enter goes where a row leads, and from the words typed in the filter to the rows, as in the
/// forms' filters; else it's the window's, and closes it.
class RowKeys final : public QObject {
 public:
  explicit RowKeys(TablePanel* table) : QObject(table), table_(table) {
    table->view()->installEventFilter(this);
    table->filter_box()->installEventFilter(this);
  }

 protected:
  bool eventFilter(QObject* watched, QEvent* event) override {
    if (event->type() != QEvent::KeyPress) return false;
    const int key = static_cast<QKeyEvent*>(event)->key();
    if (key != Qt::Key_Return && key != Qt::Key_Enter) return false;
    QTreeView* rows = table_->view();
    if (watched != rows) {
      if (table_->filter_box()->text().isEmpty()) return false;
      rows->setFocus();
      if (!rows->currentIndex().isValid()) rows->setCurrentIndex(rows->model()->index(0, 0));
      return true;
    }
    if (!rows->currentIndex().isValid()) return false;
    Q_EMIT rows->activated(rows->currentIndex());
    return true;
  }

 private:
  TablePanel* table_;
};

}  // namespace

std::vector<QStringList> EditCommands::label_history_rows(const ProgramDocument& doc, std::optional<program::Address> at) {
  std::vector<QStringList> rows;
  for (const program::LabelHistoryEntry& e : history_of(doc, at)) {
    const QString action = e.action == 0 ? tr("Add") : e.action == 1 ? tr("Remove") : e.action == 2 ? tr("Rename") : QString::number(e.action);
    rows.push_back({e.address.valid() ? QString::fromStdString(program::ghidra_address_string(e.address)) : tr("(none)"), action, QString::fromStdString(e.label),
                    QString::fromStdString(e.user), date_text(QDateTime::fromMSecsSinceEpoch(e.date))});
  }
  return rows;
}

void EditCommands::label_history(bool all) {
  const std::shared_ptr<ProgramDocument> doc = document();
  ListingView* view = window_.current_view();
  if (doc == nullptr || view == nullptr) return;
  std::optional<program::Address> at;
  if (!all) {
    const auto unit = view->model().defined_unit(view->cursor_address());
    at = unit ? unit->first : view->cursor_address();
  }
  const auto entries = std::make_shared<const std::vector<program::LabelHistoryEntry>>(history_of(*doc, at));
  if (entries->empty()) return refuse(all ? tr("No label history") : tr("No label history at %1").arg(QString::fromStdString(program::ghidra_address_string(*at))));
  auto* box = new FormDialog(&window_, QStringLiteral("label_history"), QSize(720, 360));
  box->setObjectName(QStringLiteral("LabelHistoryDialog"));
  box->set_beside();
  box->set_title(all ? tr("Label history of %1").arg(doc->name()) : tr("Label history at %1").arg(QString::fromStdString(program::ghidra_address_string(*at))));
  box->set_icon("tag");
  // The bar over the table and its foot keep a margin of their own: with it, they're on the card's lines.
  box->body()->setContentsMargins(FormDialog::body_margins() - QMargins(metrics::bar_margin, metrics::bar_margin, metrics::bar_margin, 0));
  auto* table = new TablePanel(window_.workspace().store(), "label_history", tr("No label history"), box);
  table->setObjectName(QStringLiteral("LabelHistoryTable"));
  table->set_noun(tr("changes"), tr("change"));
  const auto texts = std::make_shared<const std::vector<QStringList>>(label_history_rows(*doc, at));
  const auto cell = [texts](int column) { return [texts, column](int r) { return (*texts)[static_cast<std::size_t>(r)][column]; }; };
  const auto entry = [entries](int r) -> const program::LabelHistoryEntry& { return (*entries)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(entries->size());
  if (all) t.columns.push_back({"location", tr("Address"), cell(0), [entry](int a, int b) { return entry(a).address < entry(b).address; }, false, true});
  t.columns.push_back({"action", tr("Action"), cell(1)});
  t.columns.push_back({"label", tr("Label"), cell(2)});
  t.columns.push_back({"user", tr("User"), cell(3)});
  t.columns.push_back({"date", tr("Date"), cell(4), [entry](int a, int b) { return entry(a).date < entry(b).date; }});
  t.columns.back().whole = true;
  // A variable's is no place in the program.
  t.address = [entry](int r) {
    const program::Address a = entry(r).address;
    return a.valid() && a.space->is_memory() ? std::optional(a) : std::nullopt;
  };
  t.identity = [](int r) { return QString::number(r); };  // several at one address
  t.stretch = "label";
  table->arrange({{QStringLiteral("sort"), QStringLiteral("date")}, {QStringLiteral("descending"), true}});
  table->set_rows(std::move(t));
  // In the program the history is of, whichever is in front by then.
  const auto go = [this, of = std::weak_ptr(doc)](program::Address a) {
    const std::shared_ptr<ProgramDocument> d = of.lock();
    if (d == nullptr) return;
    if (document() != d) window_.open_program(d->path());
    if (ListingView* there = window_.current_view(); there != nullptr && document() == d) there->go_to(a);
  };
  connect(table, &TablePanel::activated, table, go);
  connect(table, &TablePanel::picked, table, go);
  connect(table, &TablePanel::context_requested, table, [table, go](QPoint global) {
    ItemMenu menu(table);
    const std::vector<program::Address> chosen = table->selected_addresses();
    if (!chosen.empty()) menu.addAction(icon("corner-down-right"), tr("Go to Address"), table, [go, to = chosen.front()] { go(to); });
    menu.addAction(icon("copy"), tr("Copy"), table, [table] { QGuiApplication::clipboard()->setText(table->selected_text()); });
    menu.exec(global);
  });
  new RowKeys(table);
  box->body()->addWidget(table, 1);
  box->show();
}

std::variant<int, QString> EditCommands::apply_enum_at(const std::shared_ptr<ProgramDocument>& doc, const std::string& type, const program::AddressSet& ranges,
                                                      bool sub_operands) {
  if (doc == nullptr) return tr("No program is open");
  changeset::ChangeSet cs;
  cs.label = "Apply Enum";
  for (const auto& [first, last] : ranges.ranges()) {
    Value::Object fields{{"address", Value::text(first.str())}, {"end", Value::text(last.str())}, {"type", Value::text(type)}};
    if (sub_operands) fields.emplace_back("sub_operands", Value::boolean(true));
    cs.items.push_back(make("equate_apply_enum", std::move(fields)));
  }
  std::vector<Value> results;
  auto done = doc->apply_changeset(cs, {}, {}, &results);
  if (!done) return QString::fromStdString(done.error().message);
  int total = 0;
  for (const Value& v : results) total += static_cast<int>(v.as_int().value_or(0));
  return total;
}

// ApplyEnumDialog: an enum of the program, and whether sub-operands count; over the selection, else
// the code unit at the cursor.
void EditCommands::apply_enum() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  program::AddressSet ranges = view->selection();
  if (ranges.ranges().empty()) {
    const auto unit = view->model().defined_unit(view->cursor_address());
    if (!unit) return refuse(tr("Select the instructions to apply an enum to"));
    ranges.add(unit->first, unit->last);
  }
  const program::DataTypeManager& types = view->model().types();
  std::vector<PickRow> enums;
  for (const program::DataTypeRecord& t : types.all()) {
    if (t.kind != program::TypeKind::Enum) continue;
    const int members = static_cast<int>(t.values.size());
    enums.push_back({.title = QString::fromStdString(t.name),
                     .quiet = QString::fromStdString(types.path(t.id)),
                     .trail = tr("%n member(s)", nullptr, static_cast<int>(members)),
                     .kind = Kind::Enum,
                     .path = true});
  }
  if (enums.empty()) return refuse(tr("The program has no enums: bring one in from an archive first"));
  std::ranges::sort(enums, {}, &PickRow::quiet);
  bool sub_operands = false;
  Pick k;
  k.title = view->selection().ranges().empty() ? tr("Apply an enum to %1").arg(QString::fromStdString(program::ghidra_address_string(ranges.first()))) : tr("Apply an enum to the selection");
  k.placeholder = tr("Filter enums…");
  k.rows = enums;
  k.what = tr("enum(s)");
  k.icon = "list-ordered";
  k.code = true;
  k.go = tr("apply");
  k.tick = tr("Apply to sub-operands");
  k.ticked = &sub_operands;
  const std::optional<int> chosen = ui::pick(&window_, k);
  if (!chosen) return;
  const auto applied = apply_enum_at(doc, enums[static_cast<std::size_t>(*chosen)].quiet.toStdString(), ranges, sub_operands);
  if (const QString* failed = std::get_if<QString>(&applied)) return refuse(refusal_text(tr("apply the enum"), *failed));
  const int set = std::get<int>(applied);
  Note note;
  if (set > 0) note.undo = undo_last(&window_, doc.get());
  notify(&window_, tr("%n equate(s) set", nullptr, static_cast<int>(set)), Tone::Neutral, std::move(note));
}

QString EditCommands::default_reference_at(const std::shared_ptr<ProgramDocument>& doc, program::Address from, int op, program::Address to) {
  if (doc == nullptr) return tr("No program is open");
  listing::ListingModel& model = doc->listing();
  if (model.program().block_at(to) == nullptr) return tr("%1 isn't in memory").arg(QString::fromStdString(program::ghidra_address_string(to)));
  // isEnabledForContext: not one that's there already.
  if (const auto refs = model.references().from().find(from); refs != model.references().from().end()) {
    for (const program::Reference& r : refs->second) {
      if (r.op == op && r.to == to) return tr("That reference is there already");
    }
  }
  const bool instruction = model.is_instruction(from);
  return refusal_text(doc->edit(tr("Create Default Reference"), [&](edit::Editor& e) -> Result<void> {
    // ReferencesPlugin.addDefaultReference: data's is DATA, an instruction's its default type.
    int type = e.ref_type("DATA");
    if (instruction) {
      auto t = e.default_memory_ref_type(from, op, to, model);
      if (!t) return std::unexpected(t.error());
      type = *t;
    }
    if (auto r = e.add_memory_reference(from, to, type, e.user_source(), op); !r) return r;
    return e.set_reference_primary(from, to, op, true);
  }));
}

void EditCommands::default_reference() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  listing::ListingModel& model = doc->listing();
  const auto unit = model.defined_unit(view->cursor_address());
  const program::Address from = unit ? unit->first : view->cursor_address();
  // The operand's address, else its value read as one in the default space.
  std::optional<program::Address> to = view->operand_link_at_cursor();
  int op = 0;
  if (model.is_instruction(from)) {
    const program::InstructionReader::Stored* stored = model.instruction_reader().find(from);
    auto in = stored != nullptr ? model.instruction_reader().view(*stored) : Result<std::shared_ptr<const program::Instruction>>(nullptr);
    if (!in || *in == nullptr) return refuse(tr("No instruction here"));
    const program::Instruction& i = **in;
    std::optional<int> found;
    for (int k = 0; k < static_cast<int>(i.operands.size()) && !found; ++k) {
      const auto& address = i.op_address[static_cast<std::size_t>(k)];
      const auto& scalar = i.op_scalar[static_cast<std::size_t>(k)];
      if (to && address && *address == *to) found = k;
      if (to && !found && scalar && scalar->value == to->offset) found = k;
    }
    if (!to) {
      // A scalar operand under the cursor.
      const std::optional<Spot> where = spot();
      if (!where || !where->constant || where->constant_op < 0) return refuse(tr("Put the cursor on an operand with an address or a value"));
      found = where->constant_op;
      to = program::Address{model.program().addresses().default_space(), static_cast<std::uint64_t>(*where->constant)};
    }
    if (!found) return refuse(tr("No operand here names %1").arg(QString::fromStdString(program::ghidra_address_string(*to))));
    op = *found;
  } else if (!to) {
    return refuse(tr("Put the cursor on a pointer's value"));
  }
  if (const QString failed = default_reference_at(doc, from, op, *to); !failed.isEmpty()) refuse(refusal_text(tr("make the reference"), failed));
}

namespace {

/// The selection's ranges, else the code unit at the cursor (else the cursor's address).
program::AddressSet chosen_ranges(ListingView& view) {
  program::AddressSet ranges = view.selection();
  if (ranges.empty()) {
    const auto unit = view.model().defined_unit(view.cursor_address());
    ranges.add(unit ? unit->first : view.cursor_address(), unit ? unit->last : view.cursor_address());
  }
  return ranges;
}

QString apply_items(ProgramDocument& doc, const char* label, std::vector<changeset::Item> items, std::vector<Value>* results = nullptr) {
  if (items.empty()) return {};
  changeset::ChangeSet cs;
  cs.label = label;
  cs.items = std::move(items);
  auto done = doc.apply_changeset(cs, {}, {}, results);
  return done ? QString() : QString::fromStdString(done.error().message);
}

}  // namespace

// DisassemblerPlugin's Disassemble (Static): DisassembleCommand(set, set, false) over the selection
// (else the cursor), falling through only.
void EditCommands::disassemble_static() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  program::AddressSet ranges = view->selection();
  if (ranges.empty()) ranges.add(view->cursor_address(), view->cursor_address());
  std::vector<changeset::Item> items;
  for (const auto& [first, last] : ranges.ranges()) {
    items.push_back(make("disassemble", {{"address", Value::text(first.str())}, {"end", Value::text(last.str())}, {"follow", Value::boolean(false)}, {"sweep", Value::boolean(true)}}));
  }
  const program::Address start = ranges.first();
  const QString why = why_not_code(doc->listing(), start);
  const std::uint64_t before = doc->commits();
  std::vector<Value> results;
  if (const QString failed = apply_items(*doc, "Disassemble Static", std::move(items), &results); !failed.isEmpty()) return refuse(refusal_text(tr("disassemble there"), failed));
  if (std::ranges::any_of(results, [](const Value& made) { return made.as_list() != nullptr && !made.as_list()->empty(); })) return;
  // Nothing made is no edit: the bookmarks it left on what was in the way go again.
  if (doc->commits() != before && doc->undo()) doc->discard_redo();
  refuse(tr("Couldn't disassemble at %1: %2").arg(QString::fromStdString(program::ghidra_address_string(start)), why));
}

// FunctionPlugin's Re-create Function: the function at the cursor made again, its body found afresh.
void EditCommands::recreate_function() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  const program::Address at = view->selection().empty() ? view->cursor_address() : view->selection().first();
  const program::Function* f = view->model().function_containing(at);
  if (f == nullptr) return refuse(tr("No function here to make again"));
  const QString name = QString::fromStdString(view->model().symbols().name(*f->symbol));
  const std::uint64_t before = doc->commits();
  const QString failed = apply_items(*doc, "Re-create Function", {make("function_create_at", {{"entry", Value::text(f->entry.str())}, {"recreate", Value::boolean(true)}})});
  if (!failed.isEmpty()) return refuse(refusal_text(tr("make the function again"), failed));
  say(doc->commits() == before ? tr("%1 is the same made again").arg(name) : tr("Made %1 again").arg(name));
}

// CreateMultipleFunctionsAction: over the selection.
void EditCommands::create_functions() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  if (view->selection().empty()) return refuse(tr("Select where the functions are"));
  std::vector<changeset::Item> items;
  for (const auto& [first, last] : view->selection().ranges()) {
    items.push_back(make("function_create_multiple", {{"address", Value::text(first.str())}, {"end", Value::text(last.str())}}));
  }
  std::vector<Value> results;
  if (const QString failed = apply_items(*doc, "Create Multiple Functions", std::move(items), &results); !failed.isEmpty()) return refuse(refusal_text(tr("create the functions"), failed));
  int made = 0;
  for (const Value& v : results) made += static_cast<int>(v.as_int().value_or(0));
  say(tr("%n function(s) made", nullptr, made));
}

std::variant<int, QString> EditCommands::auto_fallthroughs_at(const std::shared_ptr<ProgramDocument>& doc, const program::AddressSet& ranges) {
  if (doc == nullptr) return tr("No program is open");
  const listing::ListingModel& m = doc->listing();
  // FallThroughModel.override, each range in turn, all worked out before any is set.
  std::vector<changeset::Item> items;
  const auto& units = m.code_units();
  for (const auto& [min, max] : ranges.ranges()) {
    // The instruction at min, else the next.
    auto it = units.lower_bound(min);
    const auto next_instruction = [&](decltype(it) from) {
      while (from != units.end() && !from->second.is_instruction()) ++from;
      return from;
    };
    it = next_instruction(it);
    while (it != units.end() && it->first.space == min.space && it->first <= max) {
      // getDataAfter, then getInstructionBefore it.
      auto data = std::next(it);
      while (data != units.end() && data->second.is_instruction()) ++data;
      if (data == units.end()) break;
      auto before = data;
      do {
        --before;
      } while (before != units.begin() && !before->second.is_instruction());
      if (!before->second.is_instruction()) break;
      if (m.fall_through(before->first) && before->first >= min && before->first <= max) {
        // setFallThrough: to the instruction after it.
        if (auto after = next_instruction(std::next(before)); after != units.end()) {
          items.push_back(make("fall_through", {{"address", Value::text(before->first.str())}, {"to", Value::text(after->first.str())}}));
        }
      }
      it = next_instruction(std::next(data));
    }
  }
  const int count = static_cast<int>(items.size());
  if (const QString failed = apply_items(*doc, "Auto-Override", std::move(items)); !failed.isEmpty()) return failed;
  return count;
}

void EditCommands::auto_fallthroughs() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  if (view->selection().empty()) return refuse(tr("Select the code to set fall-throughs over"));
  const auto done = auto_fallthroughs_at(doc, view->selection());
  if (const QString* failed = std::get_if<QString>(&done)) return refuse(refusal_text(tr("set the fall-throughs"), *failed));
  say(tr("%n fall-through(s) set", nullptr, std::get<int>(done)));
}

// ClearPlugin's Clear Flow and Repair: ClearFlowDialog's three choices.
void EditCommands::clear_flow() {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  const program::AddressSet ranges = chosen_ranges(*view);
  // Its three choices as ticks under the question, followed as they're ticked.
  bool labels = false, data = true, repair = true;
  auto* content = new QWidget;
  content->setObjectName(QStringLiteral("ClearFlowChoices"));
  auto* column = new QVBoxLayout(content);
  column->setContentsMargins(0, 0, 0, 0);
  const auto tick = [&](const QString& text, bool& value) {
    auto* box = new QCheckBox(text, content);
    box->setChecked(value);
    connect(box, &QCheckBox::toggled, content, [&value](bool on) { value = on; });
    column->addWidget(box);
  };
  tick(tr("Clear labels too"), labels);
  tick(tr("Clear data too"), data);
  tick(tr("Repair flow"), repair);
  Ask a;
  a.title = view->selection().empty() ? tr("Clear the flow from %1?").arg(QString::fromStdString(program::ghidra_address_string(ranges.first())))
                                      : tr("Clear the flow from the selection?");
  a.body = tr("The code reached from there is cleared, then the flow repaired. Undo brings it back.");
  a.content = content;
  a.accept = tr("Clear flow");
  if (!ui::ask(&window_, a).accepted()) return;
  std::vector<changeset::Item> items;
  for (const auto& [first, last] : ranges.ranges()) {
    items.push_back(make("clear_flow", {{"address", Value::text(first.str())}, {"end", Value::text(last.str())}, {"data", Value::boolean(data)},
                                        {"labels", Value::boolean(labels)}, {"repair", Value::boolean(repair)}}));
  }
  if (const QString failed = apply_items(*doc, "Clear Flow", std::move(items)); !failed.isEmpty()) refuse(refusal_text(tr("clear the flow"), failed));
}

// FunctionPlugin's Set and Remove Stack Depth Change: the StackDepthChange map at the instruction;
// on a call, whether it's this call's change or the called function's purge.
void EditCommands::stack_depth(bool remove) {
  ListingView* view = window_.current_view();
  const std::shared_ptr<ProgramDocument> doc = document();
  if (view == nullptr || doc == nullptr) return;
  const listing::ListingModel& m = view->model();
  const auto unit = m.defined_unit(view->cursor_address());
  if (!unit || !unit->instruction) return refuse(tr("Put the cursor on an instruction"));
  const program::Address at = unit->first;
  if (remove) {
    if (!m.stack_depth_change(at)) return refuse(tr("No stack depth change is set here"));
    if (const QString failed = apply_items(*doc, "Remove Stack Depth Change", {make("prop_remove", {{"address", Value::text(at.str())}, {"map", Value::text("StackDepthChange")}})});
        !failed.isEmpty()) {
      refuse(refusal_text(tr("remove the stack depth change"), failed));
    }
    return;
  }
  // A call to a function: its purge, or this call's change, chosen with the number.
  const program::Function* callee = nullptr;
  if (const auto refs = m.references().from().find(at); refs != m.references().from().end()) {
    for (const program::Reference& r : refs->second) {
      if (m.ref_type_name(r.type).find("CALL") == std::string::npos) continue;
      if (const program::Function* f = m.function_containing(r.to); f != nullptr && f->entry == r.to) callee = f;
    }
  }
  const QString address = QString::fromStdString(program::ghidra_address_string(at));
  const std::int64_t now = m.stack_depth_change(at).value_or(0);
  constexpr std::int64_t low = std::numeric_limits<int>::min(), high = std::numeric_limits<int>::max();
  const QString title = tr("Set the stack depth change at %1?").arg(address);
  std::int64_t change = 0;
  bool purge = false;
  if (callee == nullptr) {
    Prompt p;
    p.title = title;
    p.hint = tr("In bytes, signed");
    p.accept = tr("Set change");
    const std::optional<std::int64_t> given = ui::prompt_number(&window_, p, std::clamp(now, low, high), low, high);
    if (!given) return;
    change = *given;
  } else {
    // The number, and whether it's this call's or every call's: one card, no second question.
    const QString function = callee->symbol != nullptr ? QString::fromStdString(m.symbols().name(*callee->symbol))
                                                       : QString::fromStdString(program::ghidra_address_string(callee->entry));
    auto* spin = new QSpinBox;
    spin->setObjectName(QStringLiteral("PromptField"));  // as a prompt's number field
    spin->setRange(static_cast<int>(low), static_cast<int>(high));
    spin->setValue(static_cast<int>(std::clamp(now, low, high)));
    change = spin->value();
    connect(spin, &QSpinBox::valueChanged, spin, [&change](int value) { change = value; });
    QTimer::singleShot(0, spin, [spin] {
      spin->setFocus();
      spin->selectAll();
    });
    Ask a;
    a.title = title;
    a.content = spin;
    a.rows = {{tr("This call's stack depth change"), tr("Only the call at %1").arg(address)}, {tr("%1's purge").arg(function), tr("Every call to it")}};
    a.accept = tr("Set change");
    a.width = AskWidth::Medium;
    const Answered answered = ui::ask(&window_, a);
    if (!answered.accepted()) return;
    purge = answered.row == 1;
  }
  if (purge) {
    if (const QString failed = apply_items(*doc, "Set Function Purge", {make("function_purge", {{"entry", Value::text(callee->entry.str())}, {"purge", Value::integer(change)}})});
        !failed.isEmpty()) {
      refuse(refusal_text(tr("set the function's purge"), failed));
    }
    return;
  }
  if (const QString failed = apply_items(*doc, "Set Stack Depth Change",
                                         {make("prop_set", {{"address", Value::text(at.str())}, {"map", Value::text("StackDepthChange")}, {"kind", Value::text("int")}, {"value", Value::integer(change)}})});
      !failed.isEmpty()) {
    refuse(refusal_text(tr("set the stack depth change"), failed));
  }
}

QString EditCommands::expand_block_at(const std::shared_ptr<ProgramDocument>& doc, program::Address at, std::optional<program::Address> start, std::optional<program::Address> end) {
  if (doc == nullptr) return tr("No program is open");
  changeset::ChangeSet cs;
  cs.label = "Expand Block";
  Value::Object fields{{"address", Value::text(at.str())}};
  if (start) fields.emplace_back("start", Value::text(start->str()));
  if (end) fields.emplace_back("end", Value::text(end->str()));
  cs.items.push_back(make("block_expand", std::move(fields)));
  auto done = doc->apply_changeset(cs);
  return done ? QString() : QString::fromStdString(done.error().message);
}

QString EditCommands::rename_overlay_space(const std::shared_ptr<ProgramDocument>& doc, const QString& name, const QString& new_name) {
  if (doc == nullptr) return tr("No program is open");
  changeset::ChangeSet cs;
  cs.label = "Rename Overlay Space";
  cs.items.push_back(make("overlay_rename", {{"name", Value::text(name.toStdString())}, {"new_name", Value::text(new_name.trimmed().toStdString())}}));
  auto done = doc->apply_changeset(cs);
  return done ? QString() : QString::fromStdString(done.error().message);
}

// ExpandBlockDialog: the new start (up) or end (down), the length it makes shown as it's typed.
void EditCommands::expand_block(bool up) {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const program::MemoryBlock* block = where->document->listing().program().block_at(where->address);
  if (block == nullptr) return refuse(tr("No memory block here"));
  const program::Address first = block->start, last = block->end();
  const QString name = QString::fromStdString(block->name);
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::AddressFactory& addresses = doc->listing().program().addresses();
  const QString space = QString::fromStdString(first.space->name);
  const QString start_text = QString::fromStdString(program::ghidra_address_string(first)), end_text = QString::fromStdString(program::ghidra_address_string(last));
  // An address that isn't beyond the block's edge is refused under the field; what the block can't
  // grow over (another block), once tried.
  Prompt p;
  p.title = up ? tr("Expand %1 up to which start?").arg(name) : tr("Expand %1 down to which end?").arg(name);
  p.subject = tr("%1 to %2 now").arg(start_text, end_text);
  p.value = up ? start_text : end_text;
  p.placeholder = up ? tr("New start") : tr("New end");
  p.accept = tr("Expand block");
  p.hint = up ? tr("An address before the start it has now") : tr("An address after the end it has now");
  p.check = [&](const QString& text) -> QString {
    const auto parsed = addresses.parse(text.trimmed().toStdString());
    if (!parsed || parsed->space != first.space) return tr("That isn't an address in %1").arg(space);
    if (up && first < *parsed) return tr("That's after the start of %1").arg(name);
    if (!up && *parsed < last) return tr("That's before the end of %1").arg(name);
    return {};
  };
  // What it adds, as it's typed.
  p.live = [&](const QString& text) {
    PromptLive live;
    const auto parsed = addresses.parse(text.trimmed().toStdString());
    if (!parsed) return live;
    const std::uint64_t added = up ? first.offset - parsed->offset : parsed->offset - last.offset;
    if (added == 0) live.hold = true;
    else if (up) live.note = tr("Adds %n byte(s) before %1", nullptr, static_cast<int>(added)).arg(name);
    else live.note = tr("Adds %n byte(s) after %1", nullptr, static_cast<int>(added)).arg(name);
    return live;
  };
  (void)prompt_until_done(&window_, p, [&](const QString& text) -> QString {
    const auto parsed = addresses.parse(text.trimmed().toStdString());
    if (!parsed) return tr("That isn't an address in %1").arg(space);
    if (*parsed == (up ? first : last)) return {};  // as it is: nothing to do
    return up ? expand_block_at(doc, first, *parsed, std::nullopt) : expand_block_at(doc, first, std::nullopt, *parsed);
  });
}

void EditCommands::rename_overlay() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  const program::AddressSpace* space = where->address.space;
  if (space == nullptr || !space->is_overlay()) return refuse(tr("The cursor isn't in an overlay"));
  const QString old_name = QString::fromStdString(space->name);
  const std::shared_ptr<ProgramDocument> doc = where->document;
  const program::AddressFactory& addresses = doc->listing().program().addresses();
  // A name another space has is refused under the field; what else the rename refuses, once tried.
  Prompt p;
  p.title = tr("Rename the overlay space %1?").arg(old_name);
  p.value = old_name;
  p.placeholder = tr("Name");
  p.accept = tr("Rename");
  p.hint = tr("Its addresses are written with the new name.");
  p.check = [&](const QString& text) -> QString {
    const std::string name = text.trimmed().toStdString();
    if (name == space->name) return {};
    for (const auto& other : addresses.spaces()) {
      if (other != nullptr && other->name == name) return tr("Another space is named %1").arg(text.trimmed());
    }
    return {};
  };
  (void)prompt_until_done(&window_, p, [&](const QString& text) -> QString {
    const QString name = text.trimmed();
    if (name == old_name) return {};  // as it is: nothing to do
    return rename_overlay_space(doc, old_name, name);
  });
}

void EditCommands::edit_label() {
  const std::optional<Spot> where = spot();
  if (!where) return;
  if (where->field_holder && where->on_field_name) return rename_field(*where);
  if (where->high_symbol != nullptr) return edit_high_name(*where);
  if (where->variable != 0) return edit_variable_name(*where);
  if (!where->named) return refuse(tr("Nothing here to name"));
  if (EditBox::bring_back(&window_)) return;
  const program::Address a = *where->named;
  const std::shared_ptr<ProgramDocument> doc = where->document;
  listing::ListingModel& model = doc->listing();
  const std::optional<Stored> label = where->label;
  const bool shorthand = store_.get(keys::editing_guess_shorthand);
  const bool was_guess = label && label->provenance == program::Provenance::Guess;
  // With the shorthand a guess shows its ?, so taking it off is how to say it's certain.
  const std::string seed = !label ? std::string() : shorthand ? label->name : label->shown;
  const auto apply = [=, &model](const QString& typed, bool guess) -> QString {
    QString text = typed.trimmed();
    if (text.isEmpty()) {
      if (!label) return tr("Name cannot be blank");
      // As the dialog's question, with undo to answer for it.
      return refusal_text(doc->edit(tr("Remove Label"), [&](edit::Editor& e) -> Result<void> {
        auto removed = e.remove_symbol(label->id);
        if (!removed) return std::unexpected(removed.error());
        return {};
      }));
    }
    const bool typed_mark = text.size() > 1 && text.endsWith(QLatin1Char('?'));
    const bool unchanged = label && text.toStdString() == seed;
    if (typed_mark && (guess || shorthand)) {
      guess = true;
      text.chop(1);
    }
    if (text.isEmpty() || text.endsWith(QStringLiteral("::"))) return tr("Name cannot be blank while changing namespace");
    // Left as it was, it stays as it was, whichever key took it.
    if (unchanged && !(guess && !was_guess)) return {};
    QStringList parts = text.split(QStringLiteral("::"));
    const std::string name = parts.back().toStdString() + (guess ? "?" : "");
    std::int64_t id = label ? label->id : 0;
    const auto rename_only = label && parts.size() == 1;
    if (rename_only && name == label->name) return {};
    const QString problem = refusal_text(doc->edit(label ? tr("Edit Label") : tr("Add Label"), [&](edit::Editor& e) -> Result<void> {
      if (rename_only) return e.rename_symbol(label->id, name, e.user_source());
      const program::Symbol* now = label ? model.symbols().find(label->id) : nullptr;
      const std::int64_t from = now != nullptr ? now->parent : default_namespace(model, a);
      auto parent = walk_namespaces(e, from, parts);
      if (!parent) return std::unexpected(parent.error());
      if (label) return e.rename_and_move_symbol(label->id, name, *parent, e.user_source());
      auto made = e.create_label(a, name, *parent, e.user_source());
      if (!made) return std::unexpected(made.error());
      id = *made;
      return {};
    }));
    if (problem.isEmpty() && typed_mark && !guess) doc->note_plain_name(id, name);
    return problem;
  };
  // Where the name is drawn (as stored, or the default one a label without a stored name has),
  // it's edited there.
  const QString drawn = label ? QString::fromStdString(label->shown) : drawn_name(where->host);
  if (store_.get(keys::editing_style) != "dialog" && !drawn.isEmpty()) {
    if (const std::optional<InPlace> place = name_place(where->host, drawn)) {
      const QString start = label ? QString::fromStdString(seed) : drawn;
      auto* field = new InPlaceEdit(*place, start);
      const QPointer<QWidget> host = where->host;
      field->set_follow([host, drawn] { return name_place(host, drawn); });
      // The names already at the address in the namespace it's in, which a plain name can't take.
      std::set<std::string> taken;
      const program::Symbol* self = label ? model.symbols().find(label->id) : nullptr;
      const std::int64_t parent = self != nullptr ? self->parent : default_namespace(model, a);
      for (const Stored& other : model.symbols_at(a)) {
        const program::Symbol* s = model.symbols().find(other.id);
        if ((!label || other.id != label->id) && s != nullptr && s->parent == parent) taken.insert(other.name);
      }
      const QString reach = reach_of(drawn, model.reference_count(a));
      const QString here = shown_address(a);
      field->set_check([doc, start, reach, here, taken, shorthand](const QString& typed) -> InPlaceEdit::Verdict {
        const QString text = typed.trimmed();
        if (text == start) return {reach, false};
        if (text.isEmpty()) return {tr("A name can't be empty"), true};
        QString bare = text;
        if (shorthand && bare.size() > 1 && bare.endsWith(QLatin1Char('?'))) bare.chop(1);  // a guess's mark
        const QStringList parts = bare.split(QStringLiteral("::"));
        if (parts.back().isEmpty()) return {tr("Type a name after the ::"), true};
        for (const QString& part : parts) {
          if (part.isEmpty()) continue;  // a leading :: starts from the global namespace
          if (const QString problem = name_problem(doc->listing().program().profile(), part); !problem.isEmpty()) return {problem, true};
        }
        if (parts.size() == 1 && taken.contains(text.toStdString())) return {tr("<b>%1</b> is already a name at %2").arg(text.toHtmlEscaped(), here), true};
        return {reach, false};
      });
      field->set_apply([apply, field, start, named = label.has_value()] {
        // A default name left as it is stays one.
        if (!named && field->text().trimmed() == start) return QString();
        return apply(field->text(), false);
      });
      field->set_apply_guess([apply, field] { return apply(field->text(), true); });
      field->open();
      return;
    }
  }
  EditBox* box = make_box(*where, label ? EditBox::Title{tr("Rename %1"), {QString::fromStdString(seed)}} : EditBox::Title{tr("Add a label at %1"), {shown_address(a)}},
                          label ? tr("Rename") : tr("Add"));
  if (box == nullptr) return;
  QLineEdit* line = box->add_line(tr("Name"), QString::fromStdString(seed));
  // No name isn't a way to take a label away, as it isn't where it's edited in place.
  const auto named = [apply, line, had = label.has_value()](bool guess) -> QString {
    if (line->text().trimmed().isEmpty()) return had ? tr("Type a name; Remove Label takes it away") : tr("Type a name");
    return apply(line->text(), guess);
  };
  box->set_apply([named] { return named(false); });
  box->set_apply_guess([named] { return named(true); });
  box->open();
}

void EditCommands::edit_high_name(const Spot& where) {
  const std::shared_ptr<ProgramDocument> doc = where.document;
  if (where.function == nullptr) return;
  const std::int64_t function = where.function->symbol->id;
  const std::shared_ptr<const decomp::DecodedFunction> high = where.high;
  const decomp::HighSymbol symbol = *where.high_symbol;
  const int varnode = where.high_varnode;
  const bool shorthand = store_.get(keys::editing_guess_shorthand);
  const std::string seed = symbol.name;
  const auto apply = [=](const QString& typed, bool guess) -> QString {
    std::string name = typed.trimmed().toStdString();
    const bool typed_mark = name.size() > 1 && name.ends_with('?');
    if (guess && !typed_mark) name += "?";
    if (name == seed) return {};
    std::int64_t made = 0;
    const QString problem = refusal_text(doc->edit(tr("Rename Variable"), [&](edit::Editor& e) -> Result<void> {
      if (auto r = e.rename_high_variable(function, *high, symbol, varnode, name, e.user_source()); !r) return r;
      if (auto found = e.find_variable(function, name); found && found->has_value()) made = **found;
      return {};
    }));
    if (problem.isEmpty() && typed_mark && !guess && !shorthand && made != 0) doc->note_plain_name(made, name);
    return problem;
  };
  const auto* view = where.host != nullptr ? qobject_cast<const DecompilerView*>(where.host->parentWidget()) : nullptr;
  rename_variable(where, QString::fromStdString(seed), view != nullptr ? view->uses_of(symbol.id) : 0, apply);
}

void EditCommands::edit_variable_name(const Spot& where) {
  const std::shared_ptr<ProgramDocument> doc = where.document;
  const std::int64_t id = where.variable;
  const std::optional<program::Variable> variable = variable_at(where);
  if (!variable) return;
  const bool shorthand = store_.get(keys::editing_guess_shorthand);
  const std::string seed = variable->name;
  rename_variable(where, QString::fromStdString(seed), 0, [=](const QString& typed, bool guess) -> QString {
    std::string name = typed.trimmed().toStdString();
    const bool typed_mark = name.size() > 1 && name.ends_with('?');
    if (guess && !typed_mark) name += "?";
    if (name == seed) return {};
    const QString problem = refusal_text(doc->edit(tr("Rename Variable"), [&](edit::Editor& e) { return e.rename_symbol(id, name, e.user_source()); }));
    if (problem.isEmpty() && typed_mark && !guess && !shorthand) doc->note_plain_name(id, name);
    return problem;
  });
}

void EditCommands::rename_variable(const Spot& where, const QString& name, int uses, const std::function<QString(const QString& typed, bool guess)>& apply) {
  if (EditBox::bring_back(&window_)) return;
  if (store_.get(keys::editing_style) != "dialog") {
    // Drawn as it's named, or without a guess's mark.
    QString drawn = name;
    std::optional<InPlace> place = name_place(where.host, drawn);
    if (!place && drawn.size() > 1 && drawn.endsWith(QLatin1Char('?'))) {
      drawn.chop(1);
      place = name_place(where.host, drawn);
    }
    if (place) {
      auto* field = new InPlaceEdit(*place, name);
      field->set_follow([host = where.host, drawn] { return name_place(host, drawn); });
      // The names the function has already (Editor::check_high_name refuses them), and what the
      // rename reaches: each token that names the variable.
      const program::SymbolTable& symbols = where.document->listing().symbols();
      std::set<std::string> taken;
      for (const program::Symbol& s : symbols.all()) {
        if (s.parent == where.function->symbol->id) taken.insert(symbols.name(s));
      }
      const QString in = QString::fromStdString(symbols.name(*where.function->symbol)).toHtmlEscaped();
      const QString reach = uses == 1  ? tr("Renames <b>1 use</b> in %1").arg(in)
                            : uses > 1 ? tr("Renames <b>%1 uses</b> in %2").arg(uses).arg(in)
                                       : tr("Renames <b>%1</b> in %2").arg(name.toHtmlEscaped(), in);
      field->set_check([name, reach, taken, in](const QString& typed) -> InPlaceEdit::Verdict {
        const QString text = typed.trimmed();
        if (text == name) return {reach, false};
        QString bare = text;
        if (bare.size() > 1 && bare.endsWith(QLatin1Char('?'))) bare.chop(1);  // a guess's mark
        if (const QString problem = identifier_problem(bare); !problem.isEmpty()) return {problem, true};
        if (taken.contains(text.toStdString())) return {tr("<b>%1</b> is already a name in %2").arg(text.toHtmlEscaped(), in), true};
        return {reach, false};
      });
      field->set_apply([apply, field] { return apply(field->text(), false); });
      field->set_apply_guess([apply, field] { return apply(field->text(), true); });
      field->open();
      return;
    }
  }
  EditBox* box = make_box(where, {tr("Rename %1"), {name}}, tr("Rename"));
  if (box == nullptr) return;
  QLineEdit* line = box->add_line(tr("Name"), name);
  const auto named = [apply, line](bool guess) -> QString { return line->text().trimmed().isEmpty() ? tr("Type a name") : apply(line->text(), guess); };
  box->set_apply([named] { return named(false); });
  box->set_apply_guess([named] { return named(true); });
  box->open();
}

}  // namespace geryon::ui
