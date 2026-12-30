#pragma once

#include <QJsonObject>
#include <QPointer>

#include <memory>

#include "geryon/ui/editor_tab.hh"

class QLabel;
class QToolButton;

namespace geryon::ui {

class HexView;
class ProgramDocument;
class ProgramTab;
class Workspace;

/// The Hex tab: the program's bytes beside the listing it follows, both ways: the
/// listing's cursor and selection move it, and moving here moves the listing. Pinned, it stays
/// where it is. Its bar has the Edit toggle (off in a new tab unless hex.edit_default, kept with
/// the tab), the columns and what the address column shows.
class HexTab : public EditorTab {
  Q_OBJECT

 public:
  explicit HexTab(Workspace& workspace, QWidget* parent = nullptr);
  ~HexTab() override;

  [[nodiscard]] QString title() const override;
  [[nodiscard]] QString short_title() const override;
  [[nodiscard]] Kind kind() const override { return Kind::Bytes; }
  [[nodiscard]] std::string_view options_view() const override { return "hex"; }
  [[nodiscard]] QString tip() const override;
  [[nodiscard]] QJsonObject save() const override;
  void restore(const QJsonObject& state);
  void set_pinned(bool pinned) override;

  [[nodiscard]] HexView* view() const { return view_; }
  [[nodiscard]] FindBar* find_bar() override;
  void focus_view() override;
  [[nodiscard]] ProgramTab* source() const { return source_; }
  /// The listing to follow: the one in front, or none.
  void follow(ProgramTab* tab);
  void set_editing(bool on);
  /// File mode (HexView::set_file_mode), the tab's own.
  void set_file_mode(bool on);
  [[nodiscard]] bool file_mode() const;
  [[nodiscard]] bool editing() const;

 private:
  void listing_moved();
  void listing_selected();
  void hex_moved();
  void hex_selected();
  void update_status();
  void columns_menu();
  void address_menu();

  Workspace& workspace_;
  HexView* view_ = nullptr;
  QToolButton* edit_ = nullptr;
  QToolButton* file_ = nullptr;
  QLabel* status_ = nullptr;
  QPointer<ProgramTab> source_;
  std::shared_ptr<ProgramDocument> document_;
  bool following_ = false;  ///< one view is moving the other
  QJsonObject pending_state_;
};

}  // namespace geryon::ui
