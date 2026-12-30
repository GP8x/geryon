#pragma once

#include <QPointer>
#include <QWidget>

#include <memory>
#include <optional>

#include <functional>

#include "geryon/analysis/coverage.hh"
#include "geryon/base/error.hh"
#include "geryon/formats/coverage.hh"
#include "geryon/settings/store.hh"

class QAction;
class QLabel;
class QLineEdit;
class QToolButton;
class QTreeWidget;
class QTreeWidgetItem;

namespace geryon::ui {

class EmptyStack;
class Overlays;
class ProgramDocument;
class ProgramOverlays;
class TableFooter;
struct CoverageImport;

/// Asks which of a coverage file's modules is `program`, in a quick pick over `parent`: each
/// candidate with its blocks, the likeliest first. What import_coverage asks.
[[nodiscard]] std::function<std::optional<std::size_t>(const formats::coverage::File&, const analysis::coverage::Matching&)> module_chooser(QWidget* parent,
                                                                                                                                         const QString& program);

/// The Overlays panel: the program in front's layers, the topmost first, each with its
/// switch, its color (its theme token's) and what it holds, moved up and down the drawing order;
/// and its coverage sets, imported, renamed and removed, with the expression that combines them
/// into the Coverage layer. Switches and order are the settings overlays.<id>.show and .order for
/// the built-in layers.
class OverlaysPanel : public QWidget {
  Q_OBJECT

 public:
  OverlaysPanel(settings::Store& store, Overlays& all, QWidget* parent = nullptr);
  ~OverlaysPanel() override;

  /// The program in front, or none.
  void set_document(std::shared_ptr<ProgramDocument> document);
  /// What a program with no layers offers: Import Coverage.
  void set_import(QAction* import);
  [[nodiscard]] ProgramOverlays* overlays() const;
  /// Imports a coverage file into the program in front, asking which module is the program
  /// where that isn't plain: what it came to, said in the panel too.
  Result<CoverageImport> import_file(const QString& path, std::optional<formats::coverage::Format> format = std::nullopt);
  /// Import Coverage…: a file chosen, then import_file.
  void import_coverage();
  [[nodiscard]] QTreeWidget* layers() const { return layers_; }
  [[nodiscard]] QTreeWidget* sets() const { return sets_; }
  [[nodiscard]] QLineEdit* expression() const { return expression_; }
  [[nodiscard]] QString status() const;

 Q_SIGNALS:
  /// A setting wanted in Settings, by its key's start.
  void setting_wanted(const QString& key);
  /// A row's ◀ or ▶: the listing to the layer's previous or next range.
  void step_wanted(const QString& layer, bool forward);

 protected:
  void showEvent(QShowEvent* event) override;

 private:
  void refresh();
  void fill_layers();
  void fill_sets();
  void say(const QString& text, bool error = false);
  void move_selected(int by);
  void remove_selected();
  void apply_expression();
  /// The layers and sets, or the empty state: no program, or a program with no layers.
  void show_state();

  settings::Store& store_;
  Overlays& overlays_;
  std::weak_ptr<ProgramDocument> document_;
  QPointer<ProgramOverlays> watched_;
  QMetaObject::Connection changed_, coverage_;
  QTreeWidget* layers_ = nullptr;
  QTreeWidget* sets_ = nullptr;
  QLineEdit* expression_ = nullptr;
  QLabel* status_ = nullptr;
  TableFooter* footer_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the layers and sets, or why there are none
  QAction* import_ = nullptr;
  bool filling_ = false;
  bool stale_ = true;  ///< what's shown is out of date, made again once shown
};

}  // namespace geryon::ui
