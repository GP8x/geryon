#include "tags_panel.hh"

#include <QHBoxLayout>
#include <QToolButton>
#include <algorithm>
#include <map>
#include <set>
#include <utility>

#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/functions.hh"
#include "geryon/program/program.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

/// "1 function", "3 functions".
QString functions_text(int count) { return TagsPanel::tr("%n function(s)", nullptr, static_cast<int>(count)); }

}  // namespace

TagsPanel::TagsPanel(settings::Store& store, TablePanel& panel, QObject* parent)
    : QObject(parent), store_(store), panel_(panel), rows_(std::make_shared<std::vector<Row>>()) {
  const auto button = [&](const QString& text, std::string_view icon_name, const QString& tip) {
    QToolButton* b = bar_icon(icon_name, text, tip, &panel_);
    panel_.bar()->addWidget(b);
    return b;
  };
  // The window's: a card for a yes, a prompt for a name or a comment, as the action set them up.
  const Ask dialogs = [this](const QString& question, const QString& value) {
    const Asking asking = std::exchange(asking_, {});
    if (value == QLatin1String("?yes")) {
      ui::Ask a;
      a.title = question;
      a.body = asking.words;
      a.accept = asking.accept;
      return ui::ask(&panel_, a).accepted() ? QStringLiteral("yes") : QString();
    }
    ui::Prompt p;
    p.title = question;
    p.value = value;
    p.accept = asking.accept;
    p.hint = asking.words;
    p.check = asking.check;
    p.allow_empty = asking.allow_empty;
    p.live = asking.live;
    const std::optional<QString> got = ui::prompt(&panel_, p);
    if (!got) return QString();
    return got->isNull() ? QStringLiteral("") : *got;  // empty, not Cancel
  };
  connect(button(tr("New Tag"), "plus", tr("make a tag")), &QToolButton::clicked, this, [this, dialogs] { Q_EMIT message(create(dialogs)); });
  connect(button(tr("Rename Tag"), "pencil", tr("rename the selected tag; onto another's name, merge them")), &QToolButton::clicked, this,
          [this, dialogs] { Q_EMIT message(rename_selected(dialogs)); });
  connect(button(tr("Tag Comment"), "message-square", tr("say what the selected tag means")), &QToolButton::clicked, this,
          [this, dialogs] { Q_EMIT message(comment_selected(dialogs)); });
  connect(button(tr("Delete Tag"), "trash", tr("delete the selected tag, taking it off its functions")), &QToolButton::clicked, this,
          [this, dialogs] { Q_EMIT message(delete_selected(dialogs)); });
  connect(button(tr("Tag Selection"), "tag", tr("put the selected tag on the functions in the listing's selection")), &QToolButton::clicked, this, [this] {
    if (const Row* r = selected()) Q_EMIT message(tag_selection(r->name, true));
  });
  connect(button(tr("Untag Selection"), "eraser", tr("take the selected tag off the functions in the listing's selection")), &QToolButton::clicked, this, [this] {
    if (const Row* r = selected()) Q_EMIT message(tag_selection(r->name, false));
  });
  connect(button(tr("Scope to Tag"), "crosshair", tr("keep the program's panels, search and AI to the selected tag's functions")), &QToolButton::clicked, this, [this] {
    const Row* r = selected();
    if (r == nullptr) return;
    const program::AddressSet set = functions_of(r->name);
    if (set.empty()) {
      Q_EMIT message(tr("No function has %1").arg(qs(r->name)));
      return;
    }
    Q_EMIT scope_wanted(set, tr("Tag: %1").arg(qs(r->name)));
  });
  connect(button(tr("Show as Layer"), "layers", tr("color the selected tag's functions in the views, or stop")), &QToolButton::clicked, this, [this] {
    const Row* r = selected();
    if (r == nullptr || view_ == nullptr || view_->overlays() == nullptr) return;
    const std::string id = "tag:" + r->name;
    if (view_->overlays()->remove_script_layer(id)) return;
    ProgramOverlays::ScriptLayer layer;
    layer.id = id;
    layer.name = "Tag: " + r->name;
    layer.on = true;
    layer.addresses = functions_of(r->name);
    // Its color, if functions.tags.colors gives one ("tag=#rrggbb").
    for (const std::string& pair : store_.get(keys::tags_colors, document_ != nullptr ? document_->settings_context() : settings::Context{})) {
      if (pair.starts_with(r->name + "=")) layer.token = pair.substr(r->name.size() + 1);
    }
    if (auto done = view_->overlays()->put_script_layer(layer); !done) Q_EMIT message(QString::fromStdString(done.error().message));
  });
}

TagsPanel::~TagsPanel() = default;

TableRows TagsPanel::rows(ListingView& view, std::shared_ptr<ProgramDocument> document) {
  view_ = &view;
  document_ = std::move(document);
  const listing::ListingModel& m = view.model();
  rows_ = std::make_shared<std::vector<Row>>();
  std::map<std::string, int> counts;
  for (const program::Function& f : m.functions().all()) {
    for (const std::string& t : f.tags) ++counts[t];
  }
  std::set<std::string> stored;
  if (auto all = m.program().function_tags()) {
    for (const program::FunctionTag& t : *all) {
      rows_->push_back({t.name, t.comment, counts[t.name], true});
      stored.insert(t.name);
    }
  }
  // Ghidra's predefined tags, shown until one is used (FunctionTagLoader's functionTags.xml).
  for (const std::string& name : store_.get(keys::tags_predefined)) {
    if (!stored.contains(name)) rows_->push_back({name, {}, 0, false});
  }
  std::ranges::sort(*rows_, {}, &Row::name);
  const auto rows = rows_;
  const auto row = [rows](int r) -> const Row& { return (*rows)[static_cast<std::size_t>(r)]; };
  auto colors = std::make_shared<std::map<std::string, QString>>();
  for (const std::string& pair : store_.get(keys::tags_colors, document_ != nullptr ? document_->settings_context() : settings::Context{})) {
    if (const std::size_t eq = pair.find('='); eq != std::string::npos) (*colors)[pair.substr(0, eq)] = qs(pair.substr(eq + 1));
  }
  TableRows t;
  t.count = static_cast<int>(rows_->size());
  t.columns = {
      {"name", tr("Name"), [row](int r) { return qs(row(r).name); }},
      {"count", tr("Functions"), [row](int r) { return QString::number(row(r).count); }, [row](int a, int b) { return row(a).count < row(b).count; }, true},
      {"comment", tr("Comment"), [row](int r) { return qs(row(r).comment); }},
      {"color", tr("Color"), [row, colors](int r) {
         const auto it = colors->find(row(r).name);
         return it == colors->end() ? QString() : it->second;
       }},
      {"stored", tr("In Program"), [row](int r) { return row(r).stored ? QString() : tr("predefined, unused"); }},
  };
  t.stretch = "comment";
  return t;
}

const TagsPanel::Row* TagsPanel::selected() const {
  const std::vector<int> rows = panel_.selected_rows();
  if (rows.empty() || rows.front() < 0 || static_cast<std::size_t>(rows.front()) >= rows_->size()) return nullptr;
  return &(*rows_)[static_cast<std::size_t>(rows.front())];
}

QString TagsPanel::apply(const std::string& label, std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> items, bool merge) {
  if (document_ == nullptr) return tr("No program is open");
  changeset::ChangeSet cs;
  cs.label = label;
  for (auto& [op, fields] : items) {
    changeset::Item i;
    i.op = op;
    for (auto& [k, v] : fields) i.fields.emplace_back(k, changeset::Value::text(v));
    if (op == "function_tag") {
      // "on" is a flag: the last field says which.
      i.fields.back() = {"on", changeset::Value::boolean(i.fields.back().second.as_text() != nullptr && *i.fields.back().second.as_text() == "1")};
    }
    if (op == "tag_rename" && merge) i.fields.emplace_back("merge", changeset::Value::boolean(true));
    cs.items.push_back(std::move(i));
  }
  if (auto done = document_->apply_changeset(cs); !done) return QString::fromStdString(done.error().message);
  return {};
}

QString TagsPanel::create(const Ask& ask) {
  asking_ = {tr("Create tag"), tr("A word for functions that belong together: crypto, parser"), [this](const QString& typed) {
               const QString name = typed.trimmed();
               const bool taken = std::ranges::any_of(*rows_, [&](const Row& x) { return x.stored && x.name == name.toStdString(); });
               return taken ? tr("A tag named %1 already exists").arg(name) : QString();
             }, false};
  const QString name = ask(tr("Create a function tag?"), {}).trimmed();
  asking_ = {};
  if (name.isEmpty()) return {};
  // The tag shows in the panel: nothing more to say.
  return apply("New Function Tag", {{"tag_create", {{"tag", name.toStdString()}}}});
}

QString TagsPanel::rename_selected(const Ask& ask) {
  const Row* r = selected();
  if (r == nullptr) return tr("Select a tag first");
  // Kept apart from the rows, which can be read again while a question is open.
  const std::string old = r->name;
  const bool stored = r->stored;
  const int count = r->count;
  // Onto a name another tag has, the tags are merged: the prompt says so as it's typed, and
  // its button reads Merge. Undo brings it back, so nothing more is asked.
  const auto taken = [this, old](const QString& typed) {
    const std::string n = typed.trimmed().toStdString();
    return n != old && std::ranges::any_of(*rows_, [&](const Row& x) { return x.stored && x.name == n; });
  };
  asking_ = {tr("Rename"), tr("Another tag's name merges the two."), {}, false, [this, taken, old, count](const QString& typed) {
               PromptLive live;
               if (taken(typed)) {
                 live.note = tr("%1 exists: renaming merges %2 into it and moves its %3 there").arg(typed.trimmed(), qs(old), functions_text(count));
                 live.accept = tr("Merge into %1").arg(typed.trimmed());
               }
               return live;
             }};
  const QString name = ask(tr("Rename the tag %1?").arg(qs(old)), qs(old)).trimmed();
  asking_ = {};
  if (name.isEmpty() || name.toStdString() == old) return {};
  const bool merge = taken(name);
  if (!stored) {
    const QString error = apply("New Function Tag", {{"tag_create", {{"tag", name.toStdString()}}}});
    return error.isEmpty() ? tr("Made %1").arg(name) : error;
  }
  const QString error = apply(merge ? "Merge Function Tags" : "Rename Function Tag", {{"tag_rename", {{"tag", old}, {"new_name", name.toStdString()}}}}, merge);
  return error.isEmpty() ? (merge ? tr("%1 merged into %2").arg(qs(old), name) : tr("%1 is %2 now").arg(qs(old), name)) : error;
}

QString TagsPanel::comment_selected(const Ask& ask) {
  const Row* r = selected();
  if (r == nullptr) return tr("Select a tag first");
  const std::string name = r->name;
  const bool stored = r->stored;
  // Emptied, the comment is cleared; a null answer is Cancel.
  asking_ = {tr("Set comment"), tr("Left empty, the tag has no comment."), {}, true};
  const QString comment = ask(tr("What does %1 mean?").arg(qs(name)), qs(r->comment));
  asking_ = {};
  if (comment.isNull()) return {};
  std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> items;
  if (!stored) items.push_back({"tag_create", {{"tag", name}}});
  items.push_back({"tag_comment", {{"tag", name}, {"comment", comment.toStdString()}}});
  return apply("Function Tag Comment", std::move(items));
}

QString TagsPanel::delete_selected([[maybe_unused]] const Ask& ask) {
  // Nothing to ask: one undo step puts the tag back on its functions.
  const Row* r = selected();
  if (r == nullptr || !r->stored) return tr("Select a tag of the program's first");
  const std::string name = r->name;
  const int count = r->count;
  if (const QString error = apply("Delete Function Tag", {{"tag_delete", {{"tag", name}}}}); !error.isEmpty()) return error;
  ui::Note note;
  note.undo = ui::undo_last(&panel_, document_.get());
  ui::notify(&panel_, count == 0 ? tr("Deleted the tag %1").arg(qs(name)) : tr("Deleted the tag %1 from %2").arg(qs(name), functions_text(count)), ui::Tone::Neutral,
             std::move(note));
  return {};
}

QString TagsPanel::tag_selection(const std::string& tag, bool on) {
  if (view_ == nullptr) return tr("No program is open");
  const listing::ListingModel& m = view_->model();
  std::set<const program::Function*> chosen;
  const program::AddressSet selection = view_->selection();
  if (selection.empty()) {
    if (const program::Function* f = m.function_containing(view_->cursor_address())) chosen.insert(f);
  } else {
    for (const program::Function& f : m.functions().all()) {
      if (!f.external && selection.contains(f.entry)) chosen.insert(&f);
    }
  }
  if (chosen.empty()) return tr("No function is selected");
  std::vector<std::pair<std::string, std::vector<std::pair<std::string, std::string>>>> items;
  for (const program::Function* f : chosen) items.push_back({"function_tag", {{"entry", f->entry.str()}, {"tag", tag}, {"on", on ? "1" : "0"}}});
  const QString error = apply(on ? "Tag Functions" : "Untag Functions", std::move(items));
  return error.isEmpty() ? (on ? tr("%1 put on %n function(s)", nullptr, static_cast<int>(chosen.size())) : tr("%1 taken off %n function(s)", nullptr, static_cast<int>(chosen.size()))).arg(qs(tag)) : error;
}

program::AddressSet TagsPanel::functions_of(const std::string& tag) const {
  program::AddressSet out;
  if (view_ == nullptr) return out;
  for (const program::Function& f : view_->model().functions().all()) {
    if (f.external || std::ranges::find(f.tags, tag) == f.tags.end()) continue;
    for (const auto& [first, last] : f.body) out.add(first, last);
  }
  return out;
}

}  // namespace geryon::ui
