#include "geryon/ui/editor_tab.hh"

#include <QAbstractScrollArea>

#include <set>

#include "geryon/ui/components.hh"
#include "geryon/ui/graph_view.hh"

namespace geryon::ui {

namespace {

std::set<EditorTab*>& live_tabs() {
  static std::set<EditorTab*> tabs;
  return tabs;
}

}  // namespace

EditorTab::EditorTab(QWidget* parent) : QWidget(parent) { live_tabs().insert(this); }

EditorTab::~EditorTab() { live_tabs().erase(this); }

EditorTab* EditorTab::find(quintptr id) {
  auto* tab = reinterpret_cast<EditorTab*>(id);
  return live_tabs().contains(tab) ? tab : nullptr;
}

void EditorTab::focus_view() {
  if (GraphView* graph = graph_canvas()) {
    for (QWidget* w = graph; w != nullptr && w != this; w = w->parentWidget()) {
      auto* stack = qobject_cast<EmptyStack*>(w->parentWidget());
      if (stack == nullptr || stack->showing_content()) continue;
      // It's still being made: what says so has the keyboard, till it's there.
      stack->state()->setFocus();
      connect(stack, &QStackedWidget::currentChanged, graph, [stack, graph] {
        const QWidget* keys = stack->window()->focusWidget();
        if (keys != nullptr && (keys == stack || stack->isAncestorOf(keys))) graph->setFocus();
      }, Qt::SingleShotConnection);
      return;
    }
    return graph->setFocus();
  }
  const QList<QAbstractScrollArea*> parts = findChildren<QAbstractScrollArea*>();
  for (QAbstractScrollArea* part : parts) {
    if (part->focusPolicy() != Qt::NoFocus && part->isEnabled() && part->isVisibleTo(this)) return part->setFocus();
  }
  setFocus();
}

FindBar* EditorTab::find_bar() {
  GraphView* graph = graph_canvas();
  return graph != nullptr ? &graph->find_bar() : nullptr;
}

std::string_view EditorTab::glyph() const {
  switch (kind()) {
    case Kind::Listing: return "view-listing";
    case Kind::Decompiler: return "view-decompiler";
    case Kind::Graph: return "view-function-graph";
    case Kind::Bytes: return "view-bytes";
    case Kind::Table: return "table";
    case Kind::Other: break;
  }
  return "file";
}

QString EditorTab::kind_word() const {
  switch (kind()) {
    case Kind::Listing: return tr("listing");
    case Kind::Decompiler: return tr("C");
    case Kind::Graph: return tr("graph");
    case Kind::Bytes: return tr("hex");
    case Kind::Table: return tr("table");
    case Kind::Other: break;
  }
  return {};
}

std::string_view view_token(EditorTab::Kind kind) {
  switch (kind) {
    case EditorTab::Kind::Listing: return "view.listing";
    case EditorTab::Kind::Decompiler: return "view.decompiler";
    case EditorTab::Kind::Graph: return "view.graph";
    case EditorTab::Kind::Bytes: return "view.bytes";
    case EditorTab::Kind::Table: return "view.table";
    case EditorTab::Kind::Other: break;
  }
  return "view.other";
}

}  // namespace geryon::ui
