#pragma once

#include <QJsonObject>
#include <QString>
#include <QWidget>

#include <string_view>

namespace geryon::ui {

class FindBar;
class GraphView;

/// A page of an editor area: dragged between groups and windows, split, pinned, closed.
class EditorTab : public QWidget {
  Q_OBJECT

 public:
  explicit EditorTab(QWidget* parent = nullptr);
  ~EditorTab() override;

  /// What kind of view it is: the color of its tab's icon, and of the line over its tab while
  /// in front.
  enum class Kind { Listing, Decompiler, Graph, Bytes, Table, Other };

  [[nodiscard]] virtual QString title() const = 0;
  /// Its name on its tab, where the icon and color say what kind of view it is ("main" for
  /// "Decompile: main"); its title where they don't.
  [[nodiscard]] virtual QString short_title() const { return title(); }
  /// The kind of view in a word or two ("graph", "calls"), after its name where another tab beside
  /// it has the same; empty for none.
  [[nodiscard]] virtual QString kind_word() const;
  [[nodiscard]] virtual QString tip() const = 0;
  [[nodiscard]] virtual Kind kind() const { return Kind::Other; }
  /// The view whose options its tab row's sliders button opens ("listing", "decompiler",
  /// "function_graph", "call_graph", "hex", "graph"); none for no button.
  [[nodiscard]] virtual std::string_view options_view() const { return {}; }
  /// Its tab's icon, a name icon() knows; by default its kind's.
  [[nodiscard]] virtual std::string_view glyph() const;
  /// Edits of its own not yet applied or saved: a dot on its tab.
  [[nodiscard]] virtual bool unsaved() const { return false; }
  /// At work (a decompile, a layout, a load): a spinner on its tab. A tab says state_changed()
  /// when work starts; its end is seen as the tabs are looked at again.
  [[nodiscard]] virtual bool working() const { return false; }
  /// The graph it shows, where that's what it's about.
  [[nodiscard]] virtual GraphView* graph_canvas() const { return nullptr; }
  /// The keyboard to what it's about, not to a field or a button of its bar: a tab just opened
  /// has it there. By default its graph, else its first list, table or text.
  virtual void focus_view();
  /// The find bar over what it shows, which Find opens; none where there's nothing to find in.
  [[nodiscard]] virtual FindBar* find_bar();
  /// What brings it back in a session.
  [[nodiscard]] virtual QJsonObject save() const = 0;
  /// A pinned view neither follows the others nor leads them.
  [[nodiscard]] bool pinned() const { return pinned_; }
  virtual void set_pinned(bool pinned) { pinned_ = pinned; }
  /// The tab whose address `id()` gave, if it's still there (drags carry them).
  [[nodiscard]] quintptr id() const { return reinterpret_cast<quintptr>(this); }
  [[nodiscard]] static EditorTab* find(quintptr id);

 Q_SIGNALS:
  void title_changed();
  /// unsaved() or working() may have changed.
  void state_changed();

 private:
  bool pinned_ = false;
};

/// The theme token of a kind of view's color (view.listing …).
[[nodiscard]] std::string_view view_token(EditorTab::Kind kind);

}  // namespace geryon::ui
