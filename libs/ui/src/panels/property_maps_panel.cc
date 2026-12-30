#include "property_maps_panel.hh"

#include <QHBoxLayout>
#include <QToolButton>
#include <map>

#include "geryon/changeset/changeset.hh"
#include "geryon/listing/model.hh"
#include "geryon/program/symbols.hh"
#include "geryon/settings/files.hh"
#include "geryon/ui/icons.hh"
#include "geryon/ui/listing_view.hh"
#include "geryon/ui/messages.hh"
#include "geryon/ui/overlays.hh"
#include "geryon/ui/panel_bar.hh"
#include "geryon/ui/program_document.hh"
#include "geryon/ui/table_panel.hh"
#include "geryon/ui/workspace.hh"
#include "geryon/ui_core/ui_settings.hh"

namespace geryon::ui {

namespace {

QString qs(const std::string& s) { return QString::fromStdString(s); }

QString kind_text(const program::PropertyMapInfo& m) {
  switch (m.kind) {
    case program::PropertyValue::Int: return QStringLiteral("int");
    case program::PropertyValue::Long: return QStringLiteral("long");
    case program::PropertyValue::String: return QStringLiteral("string");
    case program::PropertyValue::Void: return QStringLiteral("void");
    default: return QStringLiteral("object:") + qs(m.class_name);
  }
}

/// What deleting a known map, or its values in the selection, loses: the question and what it
/// holds, its names in bold when `rich`.
struct Loss {
  QString title, body, accept;
};
Loss loss(const std::string& map, const PropertyMapsPanel::Known& k, bool in_selection, bool rich) {
  const auto strong = [rich](const QString& text) { return rich ? QStringLiteral("<b>%1</b>").arg(text.toHtmlEscaped()) : text; };
  const QString owner = rich ? qs(k.owner).toHtmlEscaped() : qs(k.owner);
  if (in_selection) {
    return {PropertyMapsPanel::tr("Delete %1's values in the selection?").arg(qs(map)),
            PropertyMapsPanel::tr("They are %1, which %2 relies on. Undo brings them back.").arg(strong(qs(k.about)), owner),
            PropertyMapsPanel::tr("Delete values")};
  }
  return {PropertyMapsPanel::tr("Delete the property map %1?").arg(qs(map)),
          PropertyMapsPanel::tr("It holds %1, which %2 relies on. Undo brings it back.").arg(strong(qs(k.about)), owner),
          PropertyMapsPanel::tr("Delete map")};
}

changeset::Item item(std::string op, changeset::Value::Object fields) {
  changeset::Item i;
  i.op = std::move(op);
  i.fields = std::move(fields);
  return i;
}

}  // namespace

PropertyMapsPanel::Known PropertyMapsPanel::known(const std::string& name) {
  static const std::map<std::string, Known> all = {
      {"CallFixup", {"Ghidra", "the call fixups set on functions (Edit Function's Call-Fixup)"}},
      {"StackDepthChange", {"Ghidra", "the stack depth changes set at instructions"}},
      {"StringTranslations", {"Ghidra", "the strings' translations (Translate Strings)"}},
      {"Geryon Provenance", {"Geryon", "what made each AI change and patch, and the AI's review state of every item"}},
      {"Geryon Overwritten", {"Geryon", "the values analysis replaced, which putting them back needs"}},
      {"Geryon Decompiler Options", {"Geryon", "each function's own decompiler options"}},
      {"Geryon Classes", {"Geryon", "the classes' records: their parents, their members and what was found of them"}},
      {"Geryon Class Roles", {"Geryon", "what each function is to its class: a constructor, a destructor, a virtual function"}},
  };
  const auto it = all.find(name);
  return it == all.end() ? Known{} : it->second;
}

PropertyMapsPanel::PropertyMapsPanel(settings::Store& store, TablePanel& panel, QObject* parent)
    : QObject(parent), store_(store), panel_(panel), maps_(std::make_shared<std::vector<program::PropertyMapInfo>>()) {
  const auto button = [&](const QString& text, std::string_view icon_name, const QString& tip) {
    QToolButton* b = bar_icon(icon_name, text, tip, &panel_);
    panel_.bar()->addWidget(b);
    return b;
  };
  QToolButton* values = button(tr("Show Values"), "list", tr("list the selected map's addresses and values in a Search tab"));
  connect(values, &QToolButton::clicked, this, [this] {
    const program::PropertyMapInfo* m = selected();
    if (m == nullptr || view_ == nullptr) return;
    auto all = view_->model().program().property_values();
    auto mine = std::make_shared<std::vector<program::PropertyValue>>();
    if (all) {
      for (program::PropertyValue& v : *all) {
        if (v.map == m->name) mine->push_back(std::move(v));
      }
    }
    TableRows t;
    t.count = static_cast<int>(mine->size());
    const auto row = [mine](int r) -> const program::PropertyValue& { return (*mine)[static_cast<std::size_t>(r)]; };
    t.columns = {
        {"location", tr("Location"), [row](int r) { return qs(program::ghidra_address_string(row(r).address)); }, [row](int a, int b) { return row(a).address < row(b).address; }, false, true},
        {"match", tr("Value"), [row](int r) {
           const program::PropertyValue& v = row(r);
           if (v.kind == program::PropertyValue::String) return qs(v.text);
           if (v.kind == program::PropertyValue::Int || v.kind == program::PropertyValue::Long) return QString::number(v.number);
           return v.kind == program::PropertyValue::Void ? tr("(set)") : qs(v.class_name);
         }, {}, false, true},
    };
    t.address = [row](int r) { return std::optional<program::Address>(row(r).address); };
    t.all_columns = true;
    Q_EMIT values_wanted(tr("%1: %n value(s)", nullptr, t.count).arg(qs(m->name)), std::move(t));
  });
  QToolButton* layer = button(tr("Show as Layer"), "layers", tr("draw the selected map's addresses over the views, or take them away"));
  connect(layer, &QToolButton::clicked, this, &PropertyMapsPanel::toggle_layer);
  // The window's card, for the map selected; its text is the tests'.
  const auto ask = [this](bool in_selection) { return [this, in_selection](const QString&) { return ask_delete(in_selection); }; };
  QToolButton* remove = button(tr("Delete Map"), "trash", tr("remove the selected map, its values and its registration, one step"));
  connect(remove, &QToolButton::clicked, this, [this, confirm = ask(false)] { Q_EMIT message(delete_selected(false, confirm)); });
  QToolButton* remove_in = button(tr("Delete in Selection"), "eraser", tr("remove the selected map's values in the listing's selection, one step"));
  connect(remove_in, &QToolButton::clicked, this, [this, confirm = ask(true)] { Q_EMIT message(delete_selected(true, confirm)); });
}

PropertyMapsPanel::~PropertyMapsPanel() = default;

TableRows PropertyMapsPanel::rows(ListingView& view, std::shared_ptr<ProgramDocument> document) {
  view_ = &view;
  document_ = std::move(document);
  maps_ = std::make_shared<std::vector<program::PropertyMapInfo>>();
  if (auto all = view.model().program().property_maps()) *maps_ = std::move(*all);
  const auto maps = maps_;
  const auto map = [maps](int r) -> const program::PropertyMapInfo& { return (*maps)[static_cast<std::size_t>(r)]; };
  TableRows t;
  t.count = static_cast<int>(maps_->size());
  t.columns = {
      {"name", tr("Name"), [map](int r) { return qs(map(r).name); }},
      {"kind", tr("Kind"), [map](int r) { return kind_text(map(r)); }},
      {"count", tr("Values"), [map](int r) { return QString::number(map(r).count); }, [map](int a, int b) { return map(a).count < map(b).count; }, true},
      {"owner", tr("Whose"), [map](int r) {
         const Known k = known(map(r).name);
         return k.owner.empty() ? tr("other") : qs(k.owner);
       }},
      {"about", tr("What It Holds"), [map](int r) { return qs(known(map(r).name).about); }},
  };
  t.stretch = "about";
  return t;
}

const program::PropertyMapInfo* PropertyMapsPanel::selected() const {
  const std::vector<int> rows = panel_.selected_rows();
  if (rows.empty() || rows.front() < 0 || static_cast<std::size_t>(rows.front()) >= maps_->size()) return nullptr;
  return &(*maps_)[static_cast<std::size_t>(rows.front())];
}

QString PropertyMapsPanel::delete_selected(bool in_selection, const std::function<bool(const QString&)>& confirm) {
  const program::PropertyMapInfo* m = selected();
  if (m == nullptr) return tr("Select a property map first");
  if (document_ == nullptr || view_ == nullptr) return tr("No program is open");
  const program::AddressSet selection = view_->selection();
  if (in_selection && selection.empty()) return tr("Nothing is selected in the listing");
  // Kept apart from the rows, which can be read again while it asks.
  const std::string name = m->name;
  // A known map: what's lost, said first (property_maps.confirm_known).
  if (const Known k = known(name); !k.owner.empty() && store_.get(keys::property_maps_confirm_known)) {
    const Loss what = loss(name, k, in_selection, false);
    if (!confirm(what.title + QLatin1Char(' ') + what.body)) return tr("Nothing was deleted");
  }
  changeset::ChangeSet cs;
  cs.label = in_selection ? "Delete Property Values" : "Delete Property Map";
  if (in_selection) {
    for (const program::AddressSet::Range& r : selection.ranges()) {
      cs.items.push_back(item("prop_remove_range", {{"map", changeset::Value::text(name)}, {"address", changeset::Value::text(r.first.str())},
                                                    {"end", changeset::Value::text(r.last.str())}}));
    }
  } else {
    cs.items.push_back(item("prop_map_remove", {{"map", changeset::Value::text(name)}}));
  }
  if (auto done = document_->apply_changeset(cs); !done) return QString::fromStdString(done.error().message);
  return in_selection ? tr("%1's values in the selection deleted").arg(qs(name)) : tr("%1 deleted").arg(qs(name));
}

bool PropertyMapsPanel::ask_delete(bool in_selection) {
  const program::PropertyMapInfo* m = selected();
  if (m == nullptr) return false;
  const Loss what = loss(m->name, known(m->name), in_selection, true);
  ui::Ask a;
  a.kind = ui::AskKind::Warning;
  a.title = what.title;
  a.body = what.body;
  a.accept = what.accept;
  a.tick = tr("Don't ask about maps Ghidra or Geryon use");
  a.tick_setting = QString::fromLatin1(keys::property_maps_confirm_known.name);
  const ui::Answered answered = ui::ask(&panel_, a);
  if (answered.ticked && answered.accepted()) {
    (void)store_.set(keys::property_maps_confirm_known.name, settings::Value(false), settings::Scope::User);
    (void)settings::save_scope(store_, settings::Scope::User, settings::standard_dirs().user);
  }
  return answered.accepted();
}

void PropertyMapsPanel::toggle_layer() {
  const program::PropertyMapInfo* m = selected();
  if (m == nullptr || document_ == nullptr || view_ == nullptr) return;
  ProgramOverlays* overlays = view_->overlays();
  if (overlays == nullptr) return;
  const std::string id = "property:" + m->name;
  if (overlays->remove_script_layer(id)) return;
  program::AddressSet set;
  if (auto all = view_->model().program().property_values()) {
    for (const program::PropertyValue& v : *all) {
      if (v.map == m->name) set.add(v.address, view_->model().unit_end(v.address));
    }
  }
  ProgramOverlays::ScriptLayer layer;
  layer.id = id;
  layer.name = "Property: " + m->name;
  layer.on = true;
  layer.addresses = std::move(set);
  if (auto r = overlays->put_script_layer(layer); !r) Q_EMIT message(QString::fromStdString(r.error().message));
}

}  // namespace geryon::ui
