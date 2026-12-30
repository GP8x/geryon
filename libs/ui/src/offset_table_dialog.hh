#pragma once

#include <memory>

#include "geryon/changeset/offset_table.hh"
#include "geryon/ui/form_dialog.hh"

class QCheckBox;
class QComboBox;
class QLineEdit;
class QSpinBox;
class QTreeWidget;

namespace geryon::ui {

class ProgramDocument;

/// Create Offset Table (OffsetTablePlugin's Create Offset References, Geryon's way): the
/// selection's entries with their values and targets as they'd be, before anything's made.
class OffsetTableDialog : public FormDialog {
  Q_OBJECT

 public:
  OffsetTableDialog(std::shared_ptr<ProgramDocument> document, program::AddressSet selection, QWidget* parent = nullptr);

  /// The table as the form has it, or why not.
  [[nodiscard]] Result<changeset::OffsetTableQuery> query() const;
  /// Makes it, one step: what went wrong, or nothing.
  QString apply();
  void set_base(const QString& text);
  void set_size(int bytes);
  [[nodiscard]] int preview_rows() const;

 private:
  void update_preview();

  std::shared_ptr<ProgramDocument> document_;
  program::AddressSet selection_;
  QLineEdit* base_ = nullptr;
  QComboBox* base_kind_ = nullptr;
  QComboBox* size_ = nullptr;
  QCheckBox* signed_ = nullptr;
  QSpinBox* scale_ = nullptr;
  QCheckBox* disassemble_ = nullptr;
  QTreeWidget* preview_ = nullptr;
};

}  // namespace geryon::ui
