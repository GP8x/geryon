#include "geryon/ui/symbol_tree_commands.hh"
#include "geryon/ui/item_menu.hh"

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPointer>
#include <QPushButton>
#include <QStatusBar>
#include <QStyle>
#include <QTreeView>

#include <algorithm>
#include <set>
#include <utility>

#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/references.hh"
#include "geryon/program/symbols.hh"
#include "geryon/project/project.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/commands.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/main_window.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/project_session.hh"
#include "geryon/ui/symbol_tree_panel.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

using changeset::Value;

changeset::Item item(std::string op, Value::Object fields) {
  changeset::Item i;
  i.op = std::move(op);
  i.fields = std::move(fields);
  return i;
}

Value text(const std::string& s) { return Value::text(s); }
Value text(const QString& s) { return Value::text(s.toStdString()); }

}  // namespace

SymbolTreeCommands::SymbolTreeCommands(settings::Store& store, MainWindow& window, SymbolTreePanel& tree, ViewOf view, DocumentOf document)
    : QObject(&window), store_(store), window_(window), tree_(tree), view_(std::move(view)), document_(std::move(document)) {
  add_commands();
  connect(&tree_, &SymbolTreePanel::menu_requested, this, &SymbolTreeCommands::show_menu);
}

SymbolTreeCommands::~SymbolTreeCommands() = default;

void SymbolTreeCommands::add_commands() {
  CommandRegistry& commands = window_.commands();
  const QString category = tr("Symbol Tree");
  QWidget* scope = tree_.view();
  commands.add(QStringLiteral("symbol_tree.go_to"), tr("Go to Symbol"), category, [this] { go_to(); }, "arrow-right");
  commands.add(QStringLiteral("symbol_tree.rename"), tr("Rename Symbol…"), category, [this] { rename(); }, "pencil", scope);
  commands.add(QStringLiteral("symbol_tree.delete"), tr("Delete Symbols"), category, [this] { remove(); }, "trash", scope);
  commands.add(QStringLiteral("symbol_tree.create_namespace"), tr("Create Namespace…"), category, [this] { create_namespace(false); }, "braces");
  commands.add(QStringLiteral("symbol_tree.create_class"), tr("Create Class…"), category, [this] { create_namespace(true); }, "shapes");
  commands.add(QStringLiteral("symbol_tree.create_library"), tr("Create Library…"), category, [this] { create_library(); }, "package");
  commands.add(QStringLiteral("symbol_tree.create_external_location"), tr("Create External Location…"), category, [this] { external_location(true); }, "external-link");
  commands.add(QStringLiteral("symbol_tree.edit_external_location"), tr("Edit External Location…"), category, [this] { external_location(false); }, "external-link");
  // FunctionPlugin's Create External Function: an external label made a function.
  commands.add(QStringLiteral("symbol_tree.create_external_function"), tr("Create External Function"), category, [this] {
    const program::Symbol* s = single_target();
    if (s == nullptr) return;
    changeset::ChangeSet cs;
    cs.label = "Create External Function";
    cs.items.push_back(item("external_location_function", {{"address", text(s->address.str())}}));
    report(apply(cs));
  }, "square-function");
  commands.add(QStringLiteral("symbol_tree.set_external_program"), tr("Set External Program…"), category, [this] { set_external_program(); }, "link");
  commands.add(QStringLiteral("symbol_tree.convert_to_class"), tr("Convert to Class"), category, [this] { convert_to_class(); }, "shapes");
  commands.add(QStringLiteral("symbol_tree.pin"), tr("Pin Symbol"), category, [this] { pin(true); }, "pin");
  commands.add(QStringLiteral("symbol_tree.unpin"), tr("Clear Pinned Symbol"), category, [this] { pin(false); }, "pin-off");
  commands.add(QStringLiteral("symbol_tree.cut"), tr("Cut Symbols"), category, [this] { cut_symbols(); }, "scissors", scope);
  commands.add(QStringLiteral("symbol_tree.paste"), tr("Paste Symbols into Namespace"), category, [this] { paste(); }, "clipboard-paste", scope);
  QAction* follow = commands.add(QStringLiteral("symbol_tree.toggle_follow_cursor"), tr("Symbol Tree Follows the Listing"), category, [this] {
    if (store_.set(keys::symbol_tree_follow.name, !store_.get(keys::symbol_tree_follow), settings::Scope::User)) {
      (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
    }
  });
  follow->setCheckable(true);
  follow->setChecked(store_.get(keys::symbol_tree_follow));
  follow->setProperty(CommandRegistry::kSaysState, true);
  // What to choose for each that acts on what's chosen.
  const std::pair<const char*, QString> needs[] = {
      {"symbol_tree.go_to", tr("choose a symbol with an address")},
      {"symbol_tree.rename", tr("choose a symbol first")},
      {"symbol_tree.delete", tr("choose the symbols first")},
      {"symbol_tree.edit_external_location", tr("choose an external location")},
      {"symbol_tree.create_external_function", tr("choose an external label first")},
      {"symbol_tree.set_external_program", tr("choose a library first")},
      {"symbol_tree.convert_to_class", tr("choose a namespace first")},
      {"symbol_tree.pin", tr("choose a symbol not pinned yet")},
      {"symbol_tree.unpin", tr("choose a pinned symbol first")},
      {"symbol_tree.cut", tr("choose the symbols first")},
      {"symbol_tree.paste", tr("cut some symbols first")},
  };
  for (const auto& [id, words] : needs) {
    commands.set_need(QString::fromLatin1(id), words, [this, id = QString::fromLatin1(id)](QWidget* keys) {
      // A list of commands took the keyboard from the tree: what's chosen there still counts.
      const bool was = std::exchange(menu_open_, menu_open_ || (keys != nullptr && keys == tree_.view()));
      const bool fits = applies(id);
      menu_open_ = was;
      return fits;
    });
  }
}

void SymbolTreeCommands::show_menu(QPoint global) {
  ItemMenu menu;
  bool separator = false;
  menu_open_ = true;
  for (const std::string& id : store_.get(keys::menu_symbol_tree)) {
    if (id == "-") {
      separator = !menu.actions().isEmpty();
      continue;
    }
    const QString name = QString::fromStdString(id);
    QAction* a = window_.commands().action(name);
    if (a == nullptr || (name.startsWith(QStringLiteral("symbol_tree.")) && !applies(name))) continue;
    if (separator) menu.addSeparator();
    separator = false;
    menu.addAction(a);
  }
  if (store_.get(keys::symbol_tree_follow) != window_.commands().action(QStringLiteral("symbol_tree.toggle_follow_cursor"))->isChecked()) {
    window_.commands().action(QStringLiteral("symbol_tree.toggle_follow_cursor"))->setChecked(store_.get(keys::symbol_tree_follow));
  }
  if (!menu.actions().isEmpty()) menu.exec(global);
  menu_open_ = false;
}

bool SymbolTreeCommands::on_tree() const { return menu_open_ || tree_.view()->hasFocus(); }

std::vector<const program::Symbol*> SymbolTreeCommands::targets() const {
  ListingView* v = view_();
  if (v == nullptr) return {};
  const listing::ListingModel& m = v->model();
  std::vector<const program::Symbol*> out;
  if (on_tree()) {
    for (const std::int64_t id : tree_.selected_symbols()) {
      if (const program::Symbol* s = m.symbols().find(id)) out.push_back(s);
    }
    return out;
  }
  // At the listing's cursor: the code unit's primary symbol, else the external location it
  // refers to.
  const program::Address at = v->cursor_address();
  const program::Address unit = m.defined_unit(at) ? m.defined_unit(at)->first : at;
  if (const program::Symbol* s = m.primary_symbol(unit)) {
    out.push_back(s);
    return out;
  }
  if (const auto refs = m.references().from().find(unit); refs != m.references().from().end()) {
    for (const program::Reference& r : refs->second) {
      if (r.to.space == nullptr || r.to.space->type != program::SpaceType::External) continue;
      for (const program::Symbol& s : m.symbols().all()) {
        if (s.address == r.to) return {&s};
      }
    }
  }
  return out;
}

const program::Symbol* SymbolTreeCommands::single_target() const {
  const auto all = targets();
  return all.size() == 1 ? all.front() : nullptr;
}

bool SymbolTreeCommands::is_namespace_kind(const program::Symbol& s) const {
  ListingView* v = view_();
  if (v == nullptr) return false;
  const program::SymbolTable& st = v->model().symbols();
  return s.type == st.namespace_type || s.type == st.class_type || s.type == st.library_type;
}

bool SymbolTreeCommands::is_code_symbol(const program::Symbol& s) const {
  ListingView* v = view_();
  if (v == nullptr) return false;
  const program::SymbolTable& st = v->model().symbols();
  return s.type == st.label_type || s.type == st.function_type;
}

const program::Symbol* SymbolTreeCommands::library_of(const program::Symbol& s) const {
  ListingView* v = view_();
  if (v == nullptr) return nullptr;
  const program::SymbolTable& st = v->model().symbols();
  for (const program::Symbol* at = &s; at != nullptr; at = at->parent != 0 ? st.find(at->parent) : nullptr) {
    if (at->type == st.library_type) return at;
  }
  return nullptr;
}

std::int64_t SymbolTreeCommands::parent_for_new() const {
  ListingView* v = view_();
  if (v == nullptr || !on_tree()) return 0;
  const program::SymbolTable& st = v->model().symbols();
  const program::Symbol* s = st.find(tree_.current_symbol());
  if (s == nullptr) return 0;
  if (is_namespace_kind(*s) || s->type == st.function_type) return s->id;
  return st.parent_namespace(*s);
}

std::int64_t SymbolTreeCommands::paste_into() const { return parent_for_new(); }

QString SymbolTreeCommands::unique_name(const QString& base, std::int64_t parent, bool library) const {
  ListingView* v = view_();
  if (v == nullptr) return base;
  const program::SymbolTable& st = v->model().symbols();
  std::set<std::string> taken;
  for (const program::Symbol& s : st.all()) {
    if (library ? s.type == st.library_type : (s.parent == parent && is_namespace_kind(s))) taken.insert(st.name(s));
  }
  // CreateLibraryAction's NewLibrary, NewLibrary(1) …; the others' the same way.
  QString name = base;
  for (int n = 1; taken.contains(name.toStdString()); ++n) name = QStringLiteral("%1(%2)").arg(base).arg(n);
  return name;
}

bool SymbolTreeCommands::applies(const QString& id) const {
  ListingView* v = view_();
  if (v == nullptr) return false;
  const program::SymbolTable& st = v->model().symbols();
  const auto all = targets();
  const auto every = [&](auto test) { return !all.empty() && std::ranges::all_of(all, [&](const program::Symbol* s) { return test(*s); }); };
  const auto memory = [](const program::Symbol& s) { return s.address.valid() && s.address.space->type != program::SpaceType::External; };
  const auto external = [&](const program::Symbol& s) { return is_code_symbol(s) && st.external(s); };
  const SymbolTreePanel::Category category = on_tree() ? tree_.current_category() : SymbolTreePanel::Category::None;
  using Category = SymbolTreePanel::Category;
  if (id == QLatin1String("symbol_tree.go_to")) return every([&](const program::Symbol& s) { return memory(s); }) && all.size() == 1;
  if (id == QLatin1String("symbol_tree.rename")) {
    const program::Symbol* s = all.size() == 1 ? all.front() : nullptr;
    return s != nullptr && (is_code_symbol(*s) || is_namespace_kind(*s));
  }
  if (id == QLatin1String("symbol_tree.delete")) return every([&](const program::Symbol& s) { return is_code_symbol(s) || is_namespace_kind(s); });
  if (id == QLatin1String("symbol_tree.create_namespace") || id == QLatin1String("symbol_tree.create_class")) {
    if (!on_tree()) return true;
    const program::Symbol* s = st.find(tree_.current_symbol());
    if (s != nullptr) return is_namespace_kind(*s) || s->type == st.function_type || st.parent_namespace(*s) != 0;
    return category == Category::Namespaces || category == Category::Classes || category == Category::None;
  }
  if (id == QLatin1String("symbol_tree.create_library") || id == QLatin1String("symbol_tree.create_external_location")) {
    return !on_tree() || category == Category::Imports;
  }
  if (id == QLatin1String("symbol_tree.edit_external_location")) return all.size() == 1 && external(*all.front());
  if (id == QLatin1String("symbol_tree.create_external_function")) return all.size() == 1 && external(*all.front()) && all.front()->type == st.label_type;
  if (id == QLatin1String("symbol_tree.set_external_program")) {
    const program::Symbol* lib = all.size() == 1 ? library_of(*all.front()) : nullptr;
    return lib != nullptr && st.name(*lib) != "<EXTERNAL>";
  }
  if (id == QLatin1String("symbol_tree.convert_to_class")) return every([&](const program::Symbol& s) { return s.type == st.namespace_type; });
  if (id == QLatin1String("symbol_tree.pin") || id == QLatin1String("symbol_tree.unpin")) {
    const bool pinning = id == QLatin1String("symbol_tree.pin");
    return every([&](const program::Symbol& s) { return is_code_symbol(s) && memory(s); }) &&
           std::ranges::any_of(all, [&](const program::Symbol* s) { return s->pinned != pinning; });
  }
  if (id == QLatin1String("symbol_tree.cut")) return every([&](const program::Symbol& s) { return is_code_symbol(s) || s.type == st.namespace_type || s.type == st.class_type; });
  if (id == QLatin1String("symbol_tree.paste")) return !cut_.empty() && on_tree();
  return true;
}

QString SymbolTreeCommands::ask(const Prompt& prompt) {
  if (!answers_.empty()) {
    QString a = answers_.front();
    answers_.erase(answers_.begin());
    return a;
  }
  return ui::prompt(&window_, prompt).value_or(QString());
}

void SymbolTreeCommands::ask_until_done(Prompt prompt, const std::function<QString(const QString&)>& act) {
  // What `act` refuses is said under the field, the prompt open again with what was typed; an
  // answer given in advance is tried once, its failure reported.
  QString refused, why;
  const std::function<QString(const QString&)> own = prompt.check;
  prompt.check = [&refused, &why, own](const QString& value) -> QString {
    if (!why.isEmpty() && value == refused) return why;
    return own ? own(value) : QString();
  };
  for (;;) {
    const bool asked = answers_.empty();
    const QString got = ask(prompt);
    if (got.isEmpty()) return;
    why = act(got);
    if (why.isEmpty() || !asked) return report(why);
    last_error_ = why;
    refused = got;
    prompt.value = got;
  }
}

QString SymbolTreeCommands::kind_of(const program::Symbol& s) const {
  ListingView* v = view_();
  if (v == nullptr) return tr("symbol");
  const program::SymbolTable& st = v->model().symbols();
  if (s.type == st.label_type) return tr("label");
  if (s.type == st.function_type) return tr("function");
  if (s.type == st.namespace_type) return tr("namespace");
  if (s.type == st.class_type) return tr("class");
  if (s.type == st.library_type) return tr("library");
  return tr("symbol");
}

QString SymbolTreeCommands::apply(const changeset::ChangeSet& cs, std::vector<changeset::Value>* results) {
  const std::shared_ptr<ProgramDocument> doc = document_();
  if (doc == nullptr) return tr("No program is open");
  auto done = doc->apply_changeset(cs, {}, {}, results);
  return done ? QString() : QString::fromStdString(done.error().message);
}

void SymbolTreeCommands::report(const QString& failure) {
  last_error_ = failure;
  if (!failure.isEmpty()) window_.say(failure);
}

void SymbolTreeCommands::go_to() {
  const program::Symbol* s = single_target();
  ListingView* v = view_();
  if (s == nullptr || v == nullptr || !s->address.valid() || s->address.space->type == program::SpaceType::External) return;
  v->go_to(s->address);
}

void SymbolTreeCommands::rename() {
  const program::Symbol* s = single_target();
  ListingView* v = view_();
  if (s == nullptr || v == nullptr || !applies(QStringLiteral("symbol_tree.rename"))) return;
  const program::SymbolTable& st = v->model().symbols();
  const std::string old = st.name(*s);
  // What the rename needs, taken now: the symbol may be gone once the prompt is up again.
  const bool space = is_namespace_kind(*s);
  const std::string path = st.path(*s), address = s->address.str();
  Prompt p;
  p.title = tr("Rename the %1 %2?").arg(kind_of(*s), QString::fromStdString(old));
  p.value = QString::fromStdString(old);
  p.placeholder = tr("Name");
  p.accept = tr("Rename");
  p.hint = tr("A name has no spaces in it.");
  ask_until_done(p, [&](const QString& typed) -> QString {
    const QString name = typed.trimmed();
    if (name.isEmpty() || name.toStdString() == old) return {};
    changeset::ChangeSet cs;
    cs.label = "Rename Symbol";
    if (space) {
      cs.items.push_back(item("namespace_rename", {{"path", text(path)}, {"new_name", text(name)}}));
    } else {
      cs.items.push_back(item("rename", {{"address", text(address)}, {"name", text(old)}, {"new_name", text(name)}}));
    }
    return apply(cs);
  });
}

void SymbolTreeCommands::remove() {
  ListingView* v = view_();
  const std::shared_ptr<ProgramDocument> doc = document_();
  if (v == nullptr || doc == nullptr || !applies(QStringLiteral("symbol_tree.delete"))) return;
  const program::SymbolTable& st = v->model().symbols();
  std::vector<const program::Symbol*> chosen = targets();
  // What's in a chosen namespace goes with it, functions and all: not deleted again.
  std::set<std::int64_t> spaces;
  for (const program::Symbol* s : chosen) {
    if (is_namespace_kind(*s)) spaces.insert(s->id);
  }
  const auto inside = [&](const program::Symbol& s) {
    for (const program::Symbol* at = st.find(s.parent); at != nullptr; at = st.find(at->parent)) {
      if (spaces.contains(at->id)) return true;
    }
    return false;
  };
  std::erase_if(chosen, [&](const program::Symbol* s) { return inside(*s); });
  // A function stays when its name is deleted, under the next label's or its default one: with only
  // that, there's nothing to delete.
  const QString only_default = QString::fromStdString(st.shown_name(*chosen.front()));
  std::erase_if(chosen, [&](const program::Symbol* s) {
    return s->type == st.function_type && s->source == st.default_source && v->model().symbols_at(s->address).size() == 1;
  });
  if (chosen.empty()) return window_.refuse(tr("%1 is a default name, so there's nothing to delete").arg(only_default));
  int functions = 0, others = 0;
  if (!spaces.empty()) {
    for (const program::Symbol& s : st.all()) {
      if ((is_code_symbol(s) || is_namespace_kind(s)) && inside(s)) ++(s.type == st.function_type ? functions : others);
    }
  }
  const program::Symbol& first = *chosen.front();
  const bool one = chosen.size() == 1;
  const program::Address function = one && first.type == st.function_type ? first.address : program::Address{};
  const QString name = one ? QString::fromStdString(st.shown_name(first)) : tr("%1 symbols").arg(chosen.size());
  QString what = name;
  if (functions > 0 || others > 0) {
    const QString code = functions == 1 ? tr("1 function") : tr("%1 functions").arg(functions);
    const QString rest = functions == 0 ? (others == 1 ? tr("1 symbol") : tr("%1 symbols").arg(others))
                                        : (others == 1 ? tr("1 other symbol") : tr("%1 other symbols").arg(others));
    const QString held = functions == 0 ? rest : others == 0 ? code : tr("%1 and %2").arg(code, rest);
    what = one ? tr("%1 with %2 in it").arg(name, held) : tr("%1 with %2 in them").arg(name, held);
  }
  if (functions > 0 && store_.get(keys::editing_confirm_deletes)) {
    Ask a;
    a.title = tr("Delete %1?").arg(what);
    a.body = tr("The functions' signatures and variables go; the code stays. Undo brings them back.");
    a.accept = tr("Delete");
    if (!ui::ask(&window_, a).accepted()) return;
  }
  changeset::ChangeSet cs;
  cs.label = "Delete Symbols";
  for (const program::Symbol* s : chosen) {
    if (is_namespace_kind(*s)) {
      cs.items.push_back(item("namespace_delete", {{"path", text(st.path(*s))}}));
    } else {
      cs.items.push_back(item("delete", {{"address", text(s->address.str())}, {"name", text(st.name(*s))}}));
    }
  }
  const QString failure = apply(cs);
  report(failure);
  if (!failure.isEmpty()) return;
  QString said = tr("Deleted %1").arg(what);
  if (const program::Function* f = function.valid() ? doc->listing().function_at(function) : nullptr) {
    said = tr("Deleted the name %1: the function is %2 now").arg(name, QString::fromStdString(doc->listing().symbols().shown_name(*f->symbol)));
  }
  Note note;
  note.undo = undo_last(&window_, doc.get());
  notify(&window_, said, functions > 0 ? Tone::Warning : Tone::Success, std::move(note));
}

void SymbolTreeCommands::create_namespace(bool as_class) {
  if (view_() == nullptr || !applies(QStringLiteral("symbol_tree.create_namespace"))) return;
  const std::int64_t parent = parent_for_new();
  const QString base = as_class ? QStringLiteral("NewClass") : QStringLiteral("NewNamespace");
  const program::Symbol* in = parent != 0 ? view_()->model().symbols().find(parent) : nullptr;
  const QString where = in != nullptr ? QString::fromStdString(view_()->model().symbols().name(*in)) : tr("Global");
  Prompt p;
  p.title = as_class ? tr("Create a class in %1?").arg(where) : tr("Create a namespace in %1?").arg(where);
  p.value = unique_name(base, parent, false);
  p.placeholder = tr("Name");
  p.accept = as_class ? tr("Create class") : tr("Create namespace");
  p.hint = tr("A name has no spaces in it.");
  ask_until_done(p, [&](const QString& typed) -> QString {
    const QString name = typed.trimmed();
    if (name.isEmpty()) return {};
    changeset::ChangeSet cs;
    cs.label = as_class ? "Create Class" : "Create Namespace";
    Value::Object fields{{"name", text(name)}, {"parent_id", Value::integer(parent)}};
    if (as_class) fields.emplace_back("class", Value::boolean(true));
    cs.items.push_back(item("create_namespace", std::move(fields)));
    return apply(cs);
  });
}

void SymbolTreeCommands::create_library() {
  ListingView* v = view_();
  if (v == nullptr) return;
  // SymbolTable.createExternalLibrary: a name that's taken is refused, not reused.
  const auto taken = [this](const QString& typed) -> QString {
    ListingView* now = view_();
    if (now == nullptr) return {};
    const program::SymbolTable& st = now->model().symbols();
    const std::string name = typed.trimmed().toStdString();
    for (const program::Symbol& s : st.all()) {
      if (s.type == st.library_type && st.name(s) == name) return tr("A library named %1 already exists").arg(typed.trimmed());
    }
    return {};
  };
  Prompt p;
  p.title = tr("Add an external library?");
  p.value = unique_name(QStringLiteral("NewLibrary"), 0, true);
  p.placeholder = tr("Name");
  p.accept = tr("Add library");
  p.hint = tr("As programs ask for it: libc.so.6, KERNEL32.DLL");
  p.check = taken;
  ask_until_done(p, [&](const QString& typed) -> QString {
    const QString name = typed.trimmed();
    if (name.isEmpty()) return {};
    if (const QString why = taken(name); !why.isEmpty()) return why;
    changeset::ChangeSet cs;
    cs.label = "Create Library";
    cs.items.push_back(item("external_library", {{"name", text(name)}}));
    return apply(cs);
  });
}

void SymbolTreeCommands::external_location(bool create) {
  ListingView* v = view_();
  if (v == nullptr) return;
  const program::SymbolTable& st = v->model().symbols();
  const program::Symbol* s = create ? nullptr : single_target();
  if (!create && (s == nullptr || !applies(QStringLiteral("symbol_tree.edit_external_location")))) return;
  // EditExternalLocationPanel's fields: the library (with its program), the label, the address
  // in the library, and (only when making one) whether it's a function.
  QString library, label, address, path;
  const program::Symbol* lib = s != nullptr ? library_of(*s) : (on_tree() ? st.find(tree_.current_symbol()) : nullptr);
  if (lib != nullptr && lib->type != st.library_type) lib = library_of(*lib);
  if (lib != nullptr) {
    library = QString::fromStdString(st.name(*lib));
    path = QString::fromStdString(lib->library_path.value_or(std::string()));
  }
  if (s != nullptr) {
    label = QString::fromStdString(st.name(*s));
    address = QString::fromStdString(s->ext_program_address.value_or(std::string()));
  }
  bool function = false;
  if (!answers_.empty()) {
    library = ask({});
    label = ask({});
    address = ask({});
    path = ask({});
    if (create) function = ask({}) == QLatin1String("function");
  } else {
    // EditExternalLocationPanel's fields under the question; what's missing is said under them,
    // the button waiting. The values are followed as they're typed.
    auto* fields = new QWidget;
    fields->setObjectName(QStringLiteral("ExternalLocationDialog"));
    auto* form = new QFormLayout(fields);
    form->setContentsMargins(0, 0, 0, 0);
    auto* libraries = new QComboBox(fields);
    libraries->setObjectName(QStringLiteral("ExternalLocationLibrary"));
    libraries->setEditable(true);
    for (const program::Symbol& each : st.all()) {
      if (each.type == st.library_type) libraries->addItem(QString::fromStdString(st.name(each)));
    }
    libraries->setCurrentText(library);
    auto* path_edit = new QLineEdit(path, fields);
    path_edit->setObjectName(QStringLiteral("ExternalLocationPath"));
    path_edit->setPlaceholderText(tr("The library's program in this project, if any"));
    auto* label_edit = new QLineEdit(label, fields);
    label_edit->setObjectName(QStringLiteral("ExternalLocationLabel"));
    auto* address_edit = new QLineEdit(address, fields);
    address_edit->setObjectName(QStringLiteral("ExternalLocationAddress"));
    address_edit->setPlaceholderText(tr("Where it is in the library, if known"));
    form->addRow(tr("Library:"), libraries);
    form->addRow(tr("Library's program:"), path_edit);
    form->addRow(tr("Label:"), label_edit);
    form->addRow(tr("Address:"), address_edit);
    QCheckBox* function_box = nullptr;
    if (create) {
      function_box = new QCheckBox(tr("A function"), fields);
      function_box->setObjectName(QStringLiteral("ExternalLocationFunction"));
      form->addRow(QString(), function_box);
    }
    auto* missing = new QLabel(fields);
    missing->setObjectName(QStringLiteral("ExternalLocationMissing"));
    missing->setProperty("error", true);
    missing->setWordWrap(true);
    missing->hide();
    form->addRow(missing);
    Ask a;
    a.title = create ? tr("Create an external location?") : tr("Edit the external location %1?").arg(label);
    a.content = fields;
    a.accept = create ? tr("Create location") : tr("Save");
    a.width = AskWidth::Medium;
    // The card's accent button waits while something's missing, and reads Create function with A
    // function ticked.
    QPointer<QPushButton> button;
    bool typed = false;
    const auto judge = [=, &library, &label, &address, &path, &function, &typed, &button] {
      library = libraries->currentText();
      path = path_edit->text();
      label = label_edit->text();
      address = address_edit->text();
      function = function_box != nullptr && function_box->isChecked();
      QString why;
      if (library.trimmed().isEmpty()) {
        why = tr("Name the library");
      } else if (label.trimmed().isEmpty() && address.trimmed().isEmpty()) {
        why = tr("Give a label, an address or both");
      }
      missing->setText(why);
      missing->setVisible(typed && !why.isEmpty());
      missing->style()->unpolish(missing);
      missing->style()->polish(missing);
      if (button != nullptr) {
        button->setEnabled(why.isEmpty());
        if (create) button->setText(function ? tr("Create function") : tr("Create location"));
      }
    };
    const auto edited = [judge, &typed] {
      typed = true;
      judge();
    };
    connect(libraries, &QComboBox::editTextChanged, fields, edited);
    connect(path_edit, &QLineEdit::textChanged, fields, edited);
    connect(label_edit, &QLineEdit::textChanged, fields, edited);
    connect(address_edit, &QLineEdit::textChanged, fields, edited);
    if (function_box != nullptr) connect(function_box, &QCheckBox::toggled, fields, edited);
    a.wire = [&button, judge, libraries](QPushButton* accept) {
      button = accept;
      judge();
      libraries->setFocus();
    };
    if (!ui::ask(&window_, a).accepted()) return;
  }
  library = library.trimmed();
  label = label.trimmed();
  address = address.trimmed();
  path = path.trimmed();
  if (library.isEmpty()) return report(tr("Name the library"));
  if (label.isEmpty() && address.isEmpty()) return report(tr("Give a label, an address or both"));
  changeset::ChangeSet cs;
  if (create) {
    cs.label = "Create External Location";
    // getOrCreateExternalLibrary's setExternalPath, then addExtLocation (and createFunction).
    if (!path.isEmpty()) cs.items.push_back(item("external_library", {{"name", text(library)}, {"path", text(path)}}));
    Value::Object fields{{"library", text(library)}, {"label", text(label)}};
    if (!address.isEmpty()) fields.emplace_back("address", text(address));
    cs.items.push_back(item("external_location", std::move(fields)));
    std::vector<Value> results;
    if (const QString failed = apply(cs, &results); !failed.isEmpty() || !function) return report(failed);
    const Value* made = results.empty() ? nullptr : &results.back();
    if (made == nullptr || made->as_text() == nullptr) return report({});
    changeset::ChangeSet as_function;
    as_function.label = "Create External Function";
    as_function.items.push_back(item("external_location_function", {{"address", text(*made->as_text())}}));
    return report(apply(as_function));
  }
  cs.label = "Edit External Location";
  Value::Object fields{{"address", text(s->address.str())}, {"library", text(library)}, {"label", text(label)}};
  if (!address.isEmpty()) fields.emplace_back("location", text(address));
  if (!path.isEmpty()) fields.emplace_back("path", text(path));
  cs.items.push_back(item("external_location_edit", std::move(fields)));
  report(apply(cs));
}

void SymbolTreeCommands::set_external_program() {
  ListingView* v = view_();
  const program::Symbol* s = single_target();
  if (v == nullptr || s == nullptr || !applies(QStringLiteral("symbol_tree.set_external_program"))) return;
  const program::SymbolTable& st = v->model().symbols();
  const program::Symbol* lib = library_of(*s);
  // SetExternalProgramAction: a program of the project, or none to clear it.
  const QString none = tr("(none)");
  QStringList programs{none};
  if (const project::Project* p = window_.session().project()) {
    (void)p->walk([&](std::string_view, const std::vector<project::FileEntry>& files) {
      for (const project::FileEntry& f : files) {
        if (f.item.content_type == "Program") programs << QString::fromStdString(f.path);
      }
    });
  }
  const QString current = QString::fromStdString(lib->library_path.value_or(std::string()));
  QString chosen;
  if (!answers_.empty()) {
    chosen = ask({});
  } else {
    // A quick pick: no program first, then the project's programs by name with their folders, the
    // one it is now lit.
    const QString library = QString::fromStdString(st.name(*lib));
    Pick k;
    k.title = tr("Which program is %1?").arg(library);
    k.placeholder = tr("Type a program's name or folder");
    k.what = tr("program(s)");
    k.rows.push_back({tr("None"), tr("%1 stands for no program").arg(library), {}});
    for (qsizetype i = 1; i < programs.size(); ++i) {
      const QString& file = programs[i];
      const qsizetype slash = file.lastIndexOf(QLatin1Char('/'));
      PickRow row;
      row.title = slash >= 0 ? file.mid(slash + 1) : file;
      row.quiet = slash > 0 ? file.left(slash) : QStringLiteral("/");
      row.path = true;
      if (file == current) {
        row.trail = tr("now");
        k.current = static_cast<int>(i);
      }
      k.rows.push_back(std::move(row));
    }
    const std::optional<int> picked = ui::pick(&window_, k);
    if (!picked || *picked < 0 || *picked >= static_cast<int>(programs.size())) return;
    chosen = programs[*picked];
  }
  chosen = chosen.trimmed();
  if (chosen.isEmpty()) return;
  changeset::ChangeSet cs;
  cs.label = "Set External Program";
  Value::Object fields{{"name", text(st.name(*lib))}};
  if (chosen != none) fields.emplace_back("path", text(chosen));
  cs.items.push_back(item("external_library", std::move(fields)));
  report(apply(cs));
}

void SymbolTreeCommands::convert_to_class() {
  ListingView* v = view_();
  if (v == nullptr || !applies(QStringLiteral("symbol_tree.convert_to_class"))) return;
  const program::SymbolTable& st = v->model().symbols();
  changeset::ChangeSet cs;
  cs.label = "Convert to Class";
  for (const program::Symbol* s : targets()) cs.items.push_back(item("namespace_convert_class", {{"path", text(st.path(*s))}}));
  report(apply(cs));
}

void SymbolTreeCommands::pin(bool pinned) {
  ListingView* v = view_();
  if (v == nullptr || !applies(pinned ? QStringLiteral("symbol_tree.pin") : QStringLiteral("symbol_tree.unpin"))) return;
  const program::SymbolTable& st = v->model().symbols();
  changeset::ChangeSet cs;
  cs.label = pinned ? "Pin Symbol" : "Clear Pinned Symbol";
  for (const program::Symbol* s : targets()) {
    if (s->pinned == pinned) continue;
    cs.items.push_back(item("symbol_pin", {{"address", text(s->address.str())}, {"name", text(st.name(*s))}, {"pinned", Value::boolean(pinned)}}));
  }
  report(apply(cs));
}

void SymbolTreeCommands::cut_symbols() {
  if (!applies(QStringLiteral("symbol_tree.cut"))) return;
  cut_.clear();
  for (const program::Symbol* s : targets()) cut_.push_back(s->id);
  window_.say(tr("%n symbol(s) cut: Paste moves them into the namespace at the row", nullptr, static_cast<int>(cut_.size())));
}

void SymbolTreeCommands::paste() {
  ListingView* v = view_();
  if (v == nullptr || cut_.empty()) return;
  const program::SymbolTable& st = v->model().symbols();
  const std::int64_t into = paste_into();
  const program::Symbol* destination = into != 0 ? st.find(into) : nullptr;
  changeset::ChangeSet cs;
  cs.label = "Move Symbols";
  for (const std::int64_t id : cut_) {
    const program::Symbol* s = st.find(id);
    if (s == nullptr || s->id == into) continue;
    if (s->type == st.namespace_type || s->type == st.class_type) {
      Value::Object fields{{"path", text(st.path(*s))}};
      if (destination != nullptr) fields.emplace_back("to", text(st.path(*destination)));
      cs.items.push_back(item("namespace_move", std::move(fields)));
    } else {
      cs.items.push_back(item("move", {{"address", text(s->address.str())}, {"name", text(st.name(*s))}, {"to_namespace_id", Value::integer(into)}}));
    }
  }
  const QString failed = apply(cs);
  if (failed.isEmpty()) cut_.clear();
  report(failed);
}

}  // namespace geryon::ui
