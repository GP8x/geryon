#pragma once

#include <QPointer>
#include <QWidget>

#include <memory>
#include <set>
#include <string>

#include "geryon/ui/components.hh"
#include "geryon/decomp/high_text.hh"
#include "geryon/decomp/seen_pcode.hh"
#include "geryon/program/address.hh"
#include "geryon/program/functions.hh"
#include "geryon/settings/store.hh"

class QLineEdit;
class QTextBrowser;
class QToolButton;

namespace geryon::ui {

class ChipButton;
class ChoiceChip;
class ListingView;
class PanelAbout;
class ProgramDocument;
struct DecompiledResult;

/// The P-code panel. Raw: the p-code of the cursor's instruction and the ones after it in
/// its function, as the listing's PCode field formats it: the listing's (with the program's
/// overrides), pure Sleigh's, or as a decompile sees it. Varnodes show by register and address, or
/// raw (panels.pcode.raw). It follows the cursor; clicking an instruction goes there.
/// High: the function's blocks and ops in a simplification style. Those are alternative pipelines,
/// not stages of one. Clicking a varnode marks its definition and uses, which slices can follow;
/// the ops can be filtered by opcode, set against another style, and exported.
class PcodePanel : public QWidget {
  Q_OBJECT

 public:
  explicit PcodePanel(settings::Store& store, QWidget* parent = nullptr);

  void set_view(ListingView* view, std::shared_ptr<ProgramDocument> document = nullptr);
  /// With no view: the name of the program being opened, or empty for none.
  void set_opening(const QString& name) {
    opening_ = name;
    refresh();
  }
  /// Shows the p-code from the cursor (when shown).
  void refresh();
  /// The panel's text, for tests.
  [[nodiscard]] QString text() const;
  /// Marks what a token of the C refers to, in High mode's "decompile" style.
  void select_token(int op_uniq, int varnode_ref);
  /// Marks an op (by its time) and a varnode (by the decompiler's reference) of High mode's
  /// tree, if it's showing `style`: a p-code graph's focused vertex.
  void select_in_style(const std::string& style, int op_uniq, int varnode_ref);
  /// High mode's style, and the varnode selected in it by the decompiler's reference (-1: none).
  [[nodiscard]] const std::string& high_style() const { return style_; }
  [[nodiscard]] int selected_varnode_ref() const;

 Q_SIGNALS:
  void activated(program::Address a);
  /// A varnode clicked in High mode: its style, its writer's time (-1 if none) and its reference.
  void high_selected(const QString& style, int op_uniq, int varnode_ref);
  /// The Graph button asks for a p-code graph of the function shown: "control_flow",
  /// "data_flow", "combined", "stages", "slice_forward" or "slice_backward" (from the selected
  /// varnode), in High mode's style.
  void graph_requested(const QString& kind, const QString& style, int varnode_ref);

 protected:
  void showEvent(QShowEvent* event) override;

 private:
  void refresh_raw(bool overrides, bool seen);
  void refresh_high(const std::string& style);
  void render_high();
  void render_diff();
  void slice(bool forward);
  void export_high();
  [[nodiscard]] decomp::HighFormat high_format() const;
  [[nodiscard]] QString varnode_html(const decomp::HighTree& tree, int varnode, const decomp::HighFormat& format) const;

  settings::Store& store_;
  QPointer<ListingView> view_;
  std::shared_ptr<ProgramDocument> document_;
  QMetaObject::Connection document_connection_;
  PanelAbout* about_ = nullptr;
  ChoiceChip* variant_ = nullptr;
  ChipButton* raw_ = nullptr;
  QLineEdit* filter_ = nullptr;
  class RowsFilter* filtering_ = nullptr;
  ChoiceChip* compare_ = nullptr;
  QToolButton* forward_ = nullptr;
  QToolButton* backward_ = nullptr;
  QToolButton* export_ = nullptr;
  QToolButton* graph_ = nullptr;
  QTextBrowser* text_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the text, or why there is none
  QString opening_;
  settings::Store::Subscription subscription_;
  std::unique_ptr<decomp::SeenPcode> seen_;
  // High mode: what's on show, and what's asked for of it.
  const program::Function* function_ = nullptr;
  std::string style_;
  std::shared_ptr<const DecompiledResult> result_, other_;
  std::uint64_t request_ = 0;
  int selected_ = -1;  ///< a varnode
  decomp::HighSlice slice_;
};

}  // namespace geryon::ui
