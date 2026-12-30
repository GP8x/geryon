#pragma once

#include <QPointer>
#include <QWidget>

#include <memory>
#include <optional>

#include "geryon/program/address.hh"
#include "geryon/ui/components.hh"
#include "geryon/settings/store.hh"

class QTextBrowser;
class QToolButton;

namespace geryon::ui {

class ListingView;
class PanelAbout;
class ProgramDocument;

/// The Instruction panel (Ghidra's Instruction Info, ShowInstructionInfoPlugin): the
/// cursor's instruction, or a pinned one, in sections: a summary (flow, fall-through, delay slot,
/// length, their overrides), the context fields (those off the language's default marked), the
/// operands (text, scalar, address, register, mask), the encoding as a grid of bits (each
/// operand's own color, the constructors' fixed bits shaded), and the constructors SLEIGH chose,
/// each linked to its .slaspec or .sinc line. Processor Manual opens the mnemonic's page.
class InstructionPanel : public QWidget {
  Q_OBJECT

 public:
  explicit InstructionPanel(settings::Store& store, QWidget* parent = nullptr);

  void set_view(ListingView* view, std::shared_ptr<ProgramDocument> document);
  /// With no view: the name of the program being opened, or empty for none.
  void set_opening(const QString& name) {
    opening_ = name;
    refresh();
  }
  /// The cursor moved: shown again from it, unless pinned.
  void refresh();
  void set_pinned(bool pinned);
  [[nodiscard]] bool pinned() const { return pinned_; }
  [[nodiscard]] std::optional<program::Address> address() const { return address_; }
  /// The panel's HTML, for tests.
  [[nodiscard]] QString html() const;
  /// Processor Manual (Ghidra's ShowProcessorManualAction): the PDF at the mnemonic's page in
  /// instruction.manual.viewer, else what to fetch and where; the message, for tests.
  QString open_manual();

 Q_SIGNALS:
  /// A constructor's line: the source file to show at it.
  void source_wanted(const QString& file, int line);
  void pcode_wanted();
  void message(const QString& text);

 protected:
  /// Shown again: what it shows is what the cursor is on now.
  void showEvent(QShowEvent* event) override;

 private:
  void show_at(program::Address a);
  void link(const QUrl& url);

  settings::Store& store_;
  QPointer<ListingView> view_;
  std::shared_ptr<ProgramDocument> document_;
  std::optional<program::Address> address_;
  bool pinned_ = false;
  PanelAbout* title_ = nullptr;
  QToolButton* pin_ = nullptr;
  QTextBrowser* text_ = nullptr;
  EmptyStack* stack_ = nullptr;  ///< the text, or why there is none
  QString opening_;
};

}  // namespace geryon::ui
